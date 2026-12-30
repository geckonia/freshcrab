use super::*;
use crate::test_support::FakeObsGateway;

#[test]
fn person_liveness_normalizes_the_account_state() {
    // The state is trimmed once before classifying: a
    // padded confirmed is active, a padded inactive state
    // names its trimmed state, blank is unread.
    let mut gateway = FakeObsGateway::new();
    for (login, state) in [
        ("padded", " confirmed "),
        ("locked", " locked "),
        ("blank", "  "),
    ] {
        gateway.persons.insert(
            login.to_string(),
            Ok(geectl::obs::Person {
                login: login.to_string(),
                email: None,
                realname: None,
                state: state.to_string(),
            }),
        );
    }
    let mut cache = BTreeMap::new();
    assert_eq!(
        person_liveness(&gateway, &mut cache, "padded").unwrap(),
        PersonLookup::Active
    );
    assert_eq!(
        person_liveness(&gateway, &mut cache, "locked").unwrap(),
        PersonLookup::Inactive {
            state: "locked".to_string()
        }
    );
    assert!(matches!(
        person_liveness(&gateway, &mut cache, "blank").unwrap(),
        PersonLookup::Unread { .. }
    ));
    assert_eq!(
        person_liveness(&gateway, &mut cache, "ghost").unwrap(),
        PersonLookup::Missing
    );
}

#[test]
fn acting_login_seeds_group_liveness_without_a_whois_read() {
    // The acting login is known live by authentication:
    // a group whose only member is that holder is live
    // even when whois is unavailable, exactly as the
    // direct holder needs no read. Without the acting
    // login the same group is unread, never live.
    let role = |name: &str, role: &str| NamedRole {
        name: name.to_string(),
        role: role.to_string(),
        email: None,
        realname: None,
    };
    let owners = vec![Owner {
        root_project: "openSUSE:Factory".to_string(),
        project: "devel:languages:python".to_string(),
        package: Some("foo".to_string()),
        persons: Vec::new(),
        groups: vec![role("team", "bugowner"), role("team", "maintainer")],
    }];
    let mut gateway = FakeObsGateway::new();
    gateway.group_members = Ok(vec!["alice".to_string()]);
    gateway.persons.insert(
        "alice".to_string(),
        Err(GeectlError::new(
            ErrorKind::ServerError,
            "whois unavailable",
        )),
    );
    assert_eq!(
        ownership_outcome_for_owners(&gateway, &owners, "foo", Some("alice")).unwrap(),
        CheckOutcome::Pass
    );
    assert_eq!(gateway.person_calls.get(), 0, "seeded cache reads no whois");
    assert!(matches!(
        ownership_outcome_for_owners(&gateway, &owners, "foo", None).unwrap(),
        CheckOutcome::Unknown { .. }
    ));
}

#[test]
fn judged_soname_strict_grammar() {
    for provide in [
        "libfoo.so.1",
        "libfoo.so.1()(64bit)",
        "libfoo.so.1()(32bit)",
        "libfoo.so.1(V1)(64bit)",
        "libfoo.so.1(GLIBC_2.2.5)(64bit)",
        "libfoo.so.1.2.3()(64bit)",
        "libfoo.so()(64bit)",
        "libfoo.so()(32bit)",
        "libfoo.so(V1)(64bit)",
        "libfoo.socket.so.1()(64bit)",
        "libstdc++.so.6()(64bit)",
        "libpython3.11.so.1.0()(64bit)",
        "libfoo.so.1()(64bit) = 2.0-1",
    ] {
        assert_eq!(
            crate::gates::judged_soname(provide).as_deref(),
            Some(provide.split_whitespace().next().unwrap()),
            "{provide:?} is a soname"
        );
    }
    for provide in [
        "/usr/lib64/libfoo.so.1",
        "foo.so.txt",
        "/usr/lib64/foo/plugins/bar.so",
        "libfoo.so",
        "libfoo.so()",
        "libfoo.so.1()",
        "libfoo.so.1(64bit)(V1)",
        "libfoo.so.1()(64bit)extra",
        "libfoo.so.1()(128bit)",
        ".so.1",
        "libfoo.so.txt.1",
        "libfoo.so.1a",
        "foo = 1.0",
        "libfoo.so.1()(64bit)(32bit)",
    ] {
        assert_eq!(
            crate::gates::judged_soname(provide),
            None,
            "{provide:?} is no soname"
        );
    }
}

#[test]
fn binary_abi_arches_reads_exactly_the_named_cells() {
    let repo_arch = vec![
        "x86_64".to_string(),
        "aarch64".to_string(),
        "ppc64le".to_string(),
    ];
    // Unnamed: every repository arch (previous side).
    assert_eq!(
        super::binary_abi_arches("home:alice", "openSUSE_Factory", &repo_arch, None).unwrap(),
        repo_arch
    );
    // Named settled cells only, repository order: the
    // locked/excluded/out-of-scope cells are never
    // listed, so their stale binaries cannot enter.
    let settled: std::collections::BTreeSet<String> = ["aarch64".to_string()].into_iter().collect();
    assert_eq!(
        super::binary_abi_arches("home:alice", "openSUSE_Factory", &repo_arch, Some(&settled))
            .unwrap(),
        vec!["aarch64".to_string()]
    );
    // A named arch the repository does not build, and
    // an empty named set, are missing evidence.
    let foreign: std::collections::BTreeSet<String> = ["s390x".to_string()].into_iter().collect();
    assert!(
        super::binary_abi_arches("home:alice", "openSUSE_Factory", &repo_arch, Some(&foreign))
            .is_err()
    );
    let empty = std::collections::BTreeSet::new();
    assert!(
        super::binary_abi_arches("home:alice", "openSUSE_Factory", &repo_arch, Some(&empty))
            .is_err()
    );
}

#[test]
fn installed_binary_rpm_excludes_source_rpms() {
    for name in [
        "libfoo1-1.0-1.x86_64.rpm",
        "foo-1.0-1.noarch.rpm",
        "libfoo1-32bit-1.0-1.x86_64.rpm",
    ] {
        assert!(super::is_installed_binary_rpm(name), "{name}");
    }
    // Both source-RPM spellings stay off the ABI
    // surface, as does any non-RPM listing entry.
    for name in [
        "foo-1.0-1.src.rpm",
        "foo-1.0-1.nosrc.rpm",
        "foo.spec",
        "foo-1.0.tar.gz",
        "rpmlint.log",
    ] {
        assert!(!super::is_installed_binary_rpm(name), "{name}");
    }
}

#[test]
fn binary_listing_distinguishes_absence_from_unread() {
    // Confirmed absence is `None`; an actual read
    // error stays an error, never absence.
    assert_eq!(
        super::binary_listing::<Vec<String>>(Ok(vec!["a".to_string()])).unwrap(),
        Some(vec!["a".to_string()])
    );
    assert_eq!(
        super::binary_listing::<Vec<String>>(Err(geectl::error::GeectlError::new(
            geectl::error::ErrorKind::NotFound,
            "no such package",
        )))
        .unwrap(),
        None
    );
    let unread = super::binary_listing::<Vec<String>>(Err(geectl::error::GeectlError::new(
        geectl::error::ErrorKind::InternalError,
        "read failed",
    )));
    assert_eq!(
        unread.unwrap_err().kind(),
        geectl::error::ErrorKind::InternalError
    );
}

#[test]
fn binary_abi_surface_mixed_listing_judges_present_arches() {
    let surface = vec![crate::gates::BinaryAbi {
        name: "libfoo1".to_string(),
        filename: "libfoo1-1.0-1.x86_64.rpm".to_string(),
        sonames: vec!["libfoo.so.1()(64bit)".to_string()],
        obsoletes: Vec::new(),
        evr: Some("1.0-1".to_string()),
        arch: "x86_64".to_string(),
    }];
    // Binaries on one arch, confirmed absence on
    // another: the present surface is judged on both
    // sides. Previous side, the package is not carried
    // on the absent arch; candidate side, the readable
    // rows stand and the worker names the missing
    // settled arch Unknown beside them, so a proven
    // loss on the readable arch is never discarded
    // with the partial cell.
    for requested in [false, true] {
        assert_eq!(
            super::binary_abi_surface(
                requested,
                super::BinaryAbiCellCounts {
                    absent: 1,
                    empty: 0,
                    read: 2,
                },
                surface.clone(),
            ),
            Some(surface.clone())
        );
    }
    // Absent from every read cell is `None` on both
    // sides; present everywhere is the surface.
    for requested in [false, true] {
        assert_eq!(
            super::binary_abi_surface(
                requested,
                super::BinaryAbiCellCounts {
                    absent: 2,
                    empty: 0,
                    read: 2,
                },
                Vec::new(),
            ),
            None
        );
        assert_eq!(
            super::binary_abi_surface(
                requested,
                super::BinaryAbiCellCounts {
                    absent: 0,
                    empty: 0,
                    read: 2,
                },
                surface.clone(),
            ),
            Some(surface.clone())
        );
    }
}

#[test]
fn binary_abi_surface_zero_installed_requested_cell_keeps_readable_rows() {
    let surface = vec![crate::gates::BinaryAbi {
        name: "libfoo1".to_string(),
        filename: "libfoo1-1.0-1.x86_64.rpm".to_string(),
        sonames: vec!["libfoo.so.1()(64bit)".to_string()],
        obsoletes: Vec::new(),
        evr: Some("1.0-1".to_string()),
        arch: "x86_64".to_string(),
    }];
    // Candidate side: a requested settled cell whose
    // listing is present but carries zero installed
    // binaries (empty, or source RPMs only) counts
    // absent beside the readable arch's rows, which
    // still return; no surface when every requested
    // cell is empty or absent.
    assert_eq!(
        super::binary_abi_surface(
            true,
            super::BinaryAbiCellCounts {
                absent: 0,
                empty: 1,
                read: 2,
            },
            surface.clone(),
        ),
        Some(surface.clone())
    );
    assert_eq!(
        super::binary_abi_surface(
            true,
            super::BinaryAbiCellCounts {
                absent: 0,
                empty: 2,
                read: 2,
            },
            Vec::new(),
        ),
        None
    );
    assert_eq!(
        super::binary_abi_surface(
            true,
            super::BinaryAbiCellCounts {
                absent: 1,
                empty: 1,
                read: 2,
            },
            Vec::new(),
        ),
        None
    );
    // Previous side: a present-but-empty cell is a
    // package with no binaries to judge against, never
    // a new package — alone, beside an absent arch, and
    // beside a present arch's surface.
    assert_eq!(
        super::binary_abi_surface(
            false,
            super::BinaryAbiCellCounts {
                absent: 0,
                empty: 2,
                read: 2,
            },
            Vec::new(),
        ),
        Some(Vec::new())
    );
    assert_eq!(
        super::binary_abi_surface(
            false,
            super::BinaryAbiCellCounts {
                absent: 1,
                empty: 1,
                read: 2,
            },
            Vec::new(),
        ),
        Some(Vec::new())
    );
    assert_eq!(
        super::binary_abi_surface(
            false,
            super::BinaryAbiCellCounts {
                absent: 1,
                empty: 1,
                read: 2,
            },
            surface.clone(),
        ),
        Some(surface)
    );
}

/// The production `binary_abi` adapter over fake HTTP:
/// a requested arch that is absent, empty or unread
/// keeps the readable arch's rows (the worker judges
/// them and names the missing arch Unknown), an auth
/// failure propagates, and an unread previous-side cell
/// stays an error instead of a partial surface.
#[test]
fn binary_abi_adapter_keeps_readable_arches_beside_a_partial_cell() {
    use crate::http::FakeHttpClient;
    let meta = "<project name=\"home:alice\"><repository name=\"openSUSE_Factory\"><arch>x86_64</arch><arch>aarch64</arch></repository></project>";
    let read = |aarch64: FakeHttpClient, arches: Option<&BTreeSet<String>>| {
        let http = aarch64
            .with(
                "https://api.opensuse.org/source/home:alice/_meta",
                meta,
            )
            .with(
                "https://api.opensuse.org/build/home:alice/openSUSE_Factory/x86_64/foo",
                "<binarylist><binary filename=\"libfoo1-1.0-1.x86_64.rpm\" size=\"10\" mtime=\"1\"/></binarylist>",
            )
            .with(
                "https://api.opensuse.org/build/home:alice/openSUSE_Factory/x86_64/foo/libfoo1-1.0-1.x86_64.rpm?view=fileinfo",
                "<fileinfo filename=\"libfoo1-1.0-1.x86_64.rpm\"><name>libfoo1</name><version>1.0</version><release>1</release><provides>libfoo.so.1()(64bit)</provides></fileinfo>",
            );
        let obs = crate::test_support::test_obs_client(&http);
        let gateway = GeectlObsGateway::new(&obs);
        gateway.binary_abi("home:alice", "foo", "openSUSE_Factory", arches)
    };
    let settled: BTreeSet<String> = ["x86_64".to_string(), "aarch64".to_string()]
        .into_iter()
        .collect();
    let aarch64_listing = "https://api.opensuse.org/build/home:alice/openSUSE_Factory/aarch64/foo";
    // Absent, empty and unread requested cells alike:
    // the x86_64 row survives.
    for http in [
        FakeHttpClient::new().with_status(aarch64_listing, 404, "no such package"),
        FakeHttpClient::new().with(aarch64_listing, "<binarylist></binarylist>"),
        FakeHttpClient::new().with_status(aarch64_listing, 500, "boom"),
    ] {
        let surface = read(http, Some(&settled)).unwrap().unwrap();
        assert_eq!(surface.len(), 1, "{surface:?}");
        assert_eq!(surface[0].arch, "x86_64");
        assert_eq!(surface[0].sonames, vec!["libfoo.so.1()(64bit)".to_string()]);
    }
    // An unread fileinfo unreads its arch the same way:
    // aarch64 lists a binary whose fileinfo fails, and
    // only the x86_64 row returns.
    let http = FakeHttpClient::new()
        .with(
            aarch64_listing,
            "<binarylist><binary filename=\"libfoo1-1.0-1.aarch64.rpm\" size=\"10\" mtime=\"1\"/></binarylist>",
        )
        .with_status(
            "https://api.opensuse.org/build/home:alice/openSUSE_Factory/aarch64/foo/libfoo1-1.0-1.aarch64.rpm?view=fileinfo",
            500,
            "boom",
        );
    let surface = read(http, Some(&settled)).unwrap().unwrap();
    assert_eq!(surface.len(), 1, "{surface:?}");
    assert_eq!(surface[0].arch, "x86_64");
    // Previous side: an unread cell is an error, never
    // the partial surface.
    let err = read(
        FakeHttpClient::new().with_status(aarch64_listing, 500, "boom"),
        None,
    )
    .unwrap_err();
    assert_ne!(err.kind(), ErrorKind::AuthFailed);
    // Auth failure propagates on the candidate side.
    let err = read(
        FakeHttpClient::new().with_status(aarch64_listing, 401, "unauthorized"),
        Some(&settled),
    )
    .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::AuthFailed);
    let _ = crate::error::take_auth_rejection();
}

#[test]
fn devel_gitea_bearer_injection_lets_the_index_read_resolve() {
    use crate::http::FakeHttpClient;
    use geectl::auth::Credentials;
    // The injected instance Bearer <redacted> is what the
    // index read presents; the canned index serves only
    // that token.
    let http = FakeHttpClient::new().with_bearer(
        "https://src.opensuse.org/api/v1/repos/openSUSE/Factory/raw/pkgs/_meta/devel_packages",
        "instance-token",
        "foo devel:bar\n",
    );
    let obs = crate::credential_policy::SshObsClient::with_credentials(
        &http,
        Credentials::Signature {
            username: "bob".to_string(),
            key: geectl::auth::SignatureKey::File("id_ed25519".into()),
        },
    )
    .unwrap();
    let obs = super::with_devel_gitea_credentials(
        obs,
        Some(&Credentials::Bearer {
            token: "instance-token".into(),
        }),
    )
    .unwrap();
    assert_eq!(
        obs.devel_packages_lookup("foo").unwrap(),
        Some(("devel:bar".to_string(), "foo".to_string()))
    );
}

#[test]
fn devel_gitea_non_bearer_leaves_the_obs_client_building() {
    use crate::http::FakeHttpClient;
    use geectl::auth::Credentials;
    // Only a Bearer token authenticates the Gitea index read:
    // a Basic pair (or no recorded devel credential at all)
    // must not fail the OBS client build — the OBS arm still
    // serves, and the index read resolves strictly at
    // consult time in geectl.
    let http = FakeHttpClient::new();
    for gitea in [
        None,
        Some(Credentials::Basic {
            username: "bob".to_string(),
            password: "secret".into(),
        }),
        Some(Credentials::None),
    ] {
        let obs = crate::credential_policy::SshObsClient::with_credentials(
            &http,
            Credentials::Signature {
                username: "bob".to_string(),
                key: geectl::auth::SignatureKey::File("id_ed25519".into()),
            },
        )
        .unwrap();
        assert!(super::with_devel_gitea_credentials(obs, gitea.as_ref()).is_ok());
    }
}

#[test]
fn scmsync_owner_repo_parses_https_and_bare_path() {
    // The https form is geectl's parse; the bare OBS path
    // stays local, colon project and all.
    for (url, owner, repo) in [
        ("https://src.opensuse.org/pool/foo.git", "pool", "foo"),
        ("https://src.opensuse.org/devel:foo/foo", "devel:foo", "foo"),
        (
            "https://src.opensuse.org/devel:foo/foo.git",
            "devel:foo",
            "foo",
        ),
        (
            "https://user:pass@src.opensuse.org/devel:foo/foo",
            "devel:foo",
            "foo",
        ),
        ("devel:foo/foo", "devel:foo", "foo"),
        (
            "https://src.opensuse.org/devel:foo/foo#345ba614c05cdf125665cd2733c7ba3873b9a9a9d9f46efdad002e3844e3bbf2",
            "devel:foo",
            "foo",
        ),
        (
            "https://src.opensuse.org/devel:foo/foo.git#deadbeef",
            "devel:foo",
            "foo",
        ),
        (
            "https://src.opensuse.org/devel:foo/foo?token=secret",
            "devel:foo",
            "foo",
        ),
        (
            "https://src.opensuse.org/pool/foo.git?x=1#deadbeef",
            "pool",
            "foo",
        ),
        (
            "https://src.opensuse.org/devel:foo/foo/",
            "devel:foo",
            "foo",
        ),
        (
            "https://src.opensuse.org/owner/repo?x=/other/repo2",
            "owner",
            "repo",
        ),
        ("devel:foo/foo.git?x=1", "devel:foo", "foo"),
        ("devel:foo/foo#frag", "devel:foo", "foo"),
        // A URL-valued suffix must not change the bare-path
        // classification: the strip runs before it.
        (
            "devel:foo/foo.git?next=https://example.org/x",
            "devel:foo",
            "foo",
        ),
        ("pool/foo.git?next=https://example.org/x", "pool", "foo"),
        (
            "https://src.opensuse.org/pool/foo.git?next=https://example.org/x",
            "pool",
            "foo",
        ),
        (
            "https://src.opensuse.org/devel:languages:python/foo",
            "devel:languages:python",
            "foo",
        ),
    ] {
        assert_eq!(
            scmsync_owner_repo(url),
            Some((owner.to_string(), repo.to_string())),
            "{url}"
        );
    }
    // Degenerate and non-https forms fail closed, never a
    // wrong pair: ssh/scp spellings are not scmsync URLs
    // geectl accepts, and a colon in the repo segment is
    // malformed in every form.
    for url in [
        "",
        "https://src.opensuse.org",
        "not-a-url",
        "https://src.opensuse.org?x=/owner/repo",
        "git@src.opensuse.org:pool/foo.git",
        "git@src.opensuse.org:devel:foo/foo.git",
        "ssh://git@src.opensuse.org/devel:foo/foo.git",
        "src.opensuse.org:pool/foo",
        "git@src.opensuse.org:pool/foo.git?x=1",
        "[::1]:pool/foo",
        "user@[::1]:pool/foo",
        "ssh://git@[::1]:22/pool/foo",
        "a.b/c:d",
        "https://src.opensuse.org/pool/fo:o",
        "devel:foo/bar:baz",
        "git@src.opensuse.org:/pool/foo.git",
    ] {
        assert_eq!(scmsync_owner_repo(url), None, "{url}");
    }
}

#[test]
fn scmsync_url_form_routes_through_geectl_parse() {
    // The URL form is geectl's parse, not a local weaker
    // one: exactly one owner and repo with valid names,
    // http/https (git+https included). Extra segments,
    // invalid names, and ssh/scp forms fail closed; the
    // bare OBS path stays local.
    assert_eq!(
        scmsync_owner_repo("git+https://src.opensuse.org/pool/foo.git"),
        Some(("pool".to_string(), "foo".to_string()))
    );
    assert_eq!(
        scmsync_endpoint("git+https://src.opensuse.org/pool/foo"),
        ScmsyncEndpoint::Named("https://src.opensuse.org:443".to_string())
    );
    for url in [
        "https://src.opensuse.org/extra/pool/foo",
        "https://src.opensuse.org/pool/foo bar",
        "https://src.opensuse.org/pool/../foo",
        "ssh://git@src.opensuse.org/pool/foo.git",
        "git@src.opensuse.org:pool/foo.git",
        "src.opensuse.org:pool/foo",
    ] {
        assert_eq!(scmsync_owner_repo(url), None, "{url}");
        assert_eq!(scmsync_endpoint(url), ScmsyncEndpoint::Malformed, "{url}");
    }
    // The bare path and the client base URL keep their
    // local readings.
    assert_eq!(
        scmsync_owner_repo("devel:foo/foo"),
        Some(("devel:foo".to_string(), "foo".to_string()))
    );
    assert_eq!(
        scmsync_endpoint("https://src.opensuse.org"),
        ScmsyncEndpoint::Named("https://src.opensuse.org:443".to_string())
    );
}

#[test]
fn bare_scmsync_requires_exactly_two_valid_names() {
    // The bare path gets the URL form's discipline: exactly
    // one owner and one repo, with geectl's name rules
    // (owner may carry the project colon, repo may not).
    // Extra segments are not silently dropped to the last
    // two, and an invalid name names no repo.
    assert_eq!(
        scmsync_owner_repo("devel:foo/foo.git/"),
        Some(("devel:foo".to_string(), "foo".to_string()))
    );
    for url in [
        "extra/pool/foo",
        "pool",
        "pool/foo bar",
        "pool bar/foo",
        "../foo",
        "pool/..",
        "./foo",
        "pool/.",
        "pool/foo+bar",
        "pool/.git",
    ] {
        assert_eq!(scmsync_owner_repo(url), None, "{url}");
        assert_eq!(scmsync_endpoint(url), ScmsyncEndpoint::Malformed, "{url}");
    }
}

#[test]
fn scmsync_endpoint_distinguishes_malformed_hosts_from_bare_paths() {
    for url in [
        "git@[::1]garbage/owner/repo",
        "https://[::1]garbage/owner/repo",
        "git@[::1]garbage:owner/repo",
        "https://[::1/owner/repo",
        "git@[::1/owner/repo",
        "git@[::1:owner/repo",
        "https://[::1]:abc/owner/repo",
        "https://src.opensuse.org:abc/pool/foo",
        "https://src.opensuse.org:99999/pool/foo",
        "https://src.opensuse.org:443:80/pool/foo",
        "https://:443/owner/repo",
        "https:///owner/repo",
        "git@:owner/repo",
        "[::1]pool/foo",
    ] {
        assert_eq!(scmsync_endpoint(url), ScmsyncEndpoint::Malformed, "{url}");
        assert_eq!(scmsync_owner_repo(url), None, "{url}");
    }
    // A `user@host` with no separator colon is a malformed
    // explicit host too, and names no coordinates either.
    assert_eq!(
        scmsync_endpoint("git@host/owner/repo"),
        ScmsyncEndpoint::Malformed
    );
    assert_eq!(scmsync_owner_repo("git@host/owner/repo"), None);
    // The scp-like form is not a scmsync URL geectl
    // accepts, bracketed host or not: malformed, no
    // coordinates.
    assert_eq!(
        scmsync_endpoint("git@[::1]:owner/repo"),
        ScmsyncEndpoint::Malformed
    );
    assert_eq!(scmsync_owner_repo("git@[::1]:owner/repo"), None);
    for url in ["devel:foo/foo", "pool/foo", "owner/repo", ""] {
        assert_eq!(scmsync_endpoint(url), ScmsyncEndpoint::BarePath, "{url}");
    }
}

/// Endpoint and coordinates come from the same suffix-free
/// input: a URL-valued query or fragment must not change the
/// endpoint, and a plain suffix must not reach the repo name.
#[test]
fn scmsync_endpoint_and_owner_repo_share_the_suffix_free_input() {
    assert_eq!(
        scmsync_endpoint("git@src.opensuse.org:pool/foo.git?next=https://example.org/x"),
        ScmsyncEndpoint::Malformed
    );
    assert_eq!(
        scmsync_endpoint("devel:foo/foo.git?next=https://example.org/x"),
        ScmsyncEndpoint::BarePath
    );
    assert_eq!(
        scmsync_endpoint("pool/foo.git?next=https://example.org/x"),
        ScmsyncEndpoint::BarePath
    );
    // A URL-valued suffix cannot smuggle its host into a
    // rejected form either: still malformed, no pair.
    assert_eq!(
        scmsync_endpoint("git@evil.example:pool/foo?next=https://src.opensuse.org/x"),
        ScmsyncEndpoint::Malformed
    );
    assert_eq!(
        scmsync_owner_repo("git@evil.example:pool/foo?next=https://src.opensuse.org/x"),
        None
    );
}

/// A bracketed IPv6 host is the host, not its first colon
/// segment: `[2001:db8::1]` and `[2001:db8::2]` are different
/// endpoints, and the port after the bracket is part of the endpoint.
#[test]
fn scmsync_endpoint_keeps_bracketed_ipv6_whole() {
    assert_eq!(
        scmsync_endpoint("https://[2001:db8::1]:8443/owner/repo"),
        ScmsyncEndpoint::Named("https://[2001:db8::1]:8443".to_string())
    );
    assert_eq!(
        scmsync_endpoint("https://user:pass@[2001:db8::1]/owner/repo"),
        ScmsyncEndpoint::Named("https://[2001:db8::1]:443".to_string())
    );
    assert_eq!(
        scmsync_endpoint("git@[2001:db8::1]:owner/repo"),
        ScmsyncEndpoint::Malformed
    );
    assert_ne!(
        scmsync_endpoint("https://[2001:db8::1]/owner/repo"),
        scmsync_endpoint("https://[2001:db8::2]/owner/repo")
    );
    // A plain host with a port keeps the port: the endpoint
    // is the identity, and two ports on one host differ.
    assert_eq!(
        scmsync_endpoint("https://src.opensuse.org:8443/owner/repo"),
        ScmsyncEndpoint::Named("https://src.opensuse.org:8443".to_string())
    );
}

/// Garbage after a closing bracket is malformed, not the
/// bare bracketed host and not a kept-whole endpoint string:
/// `https://[::1]garbage/...` names no endpoint a client
/// could ever spell, so it is `Malformed` — distinct from a
/// bare path, which legitimately names none. The endpoint
/// check rejects it instead of reading through it as-is.
#[test]
fn scmsync_endpoint_rejects_garbage_after_closing_bracket() {
    assert_eq!(
        scmsync_endpoint("https://[::1]garbage/team/pkg"),
        ScmsyncEndpoint::Malformed
    );
    assert_ne!(
        scmsync_endpoint("https://[::1]garbage/team/pkg"),
        scmsync_endpoint("https://[::1]/team/pkg")
    );
    assert_ne!(
        scmsync_endpoint("https://[::1]garbage:8443/team/pkg"),
        scmsync_endpoint("https://[::1]:8443/team/pkg")
    );
    assert_eq!(
        scmsync_endpoint("git@[::1]garbage:owner/repo"),
        ScmsyncEndpoint::Malformed
    );
    assert_eq!(
        scmsync_endpoint("git@[::1]:owner/repo"),
        ScmsyncEndpoint::Malformed
    );
}

/// An explicit port is part of the endpoint: two instances
/// on one host with different ports are different endpoints,
/// and the same host without a port is the same endpoint.
#[test]
fn scmsync_endpoint_keeps_explicit_ports_distinct() {
    assert_eq!(
        scmsync_endpoint("https://host.example:8443/owner/repo"),
        ScmsyncEndpoint::Named("https://host.example:8443".to_string())
    );
    assert_ne!(
        scmsync_endpoint("https://host.example:8443/owner/repo"),
        scmsync_endpoint("https://host.example:9443/owner/repo")
    );
    assert_eq!(
        scmsync_endpoint("https://host.example/owner/repo"),
        scmsync_endpoint("https://host.example/owner/other")
    );
}

/// A default port spelled out names the same endpoint as
/// the bare host: the effective port is what compares, per
/// geectl's same_api_url -- https :443 and http :80 are
/// the scheme defaults, any other explicit port stays
/// distinct. The scheme itself is part of the identity:
/// http on :80 and https on :443 are different services on
/// one host, never the same endpoint.
#[test]
fn scmsync_endpoint_default_port_spelling_is_the_same_endpoint() {
    assert_eq!(
        scmsync_endpoint("https://host.example:443/owner/repo"),
        scmsync_endpoint("https://host.example/owner/repo")
    );
    assert_eq!(
        scmsync_endpoint("http://host.example:80/owner/repo"),
        scmsync_endpoint("http://host.example/owner/repo")
    );
    assert_eq!(
        scmsync_endpoint("https://[2001:db8::1]:443/owner/repo"),
        scmsync_endpoint("https://[2001:db8::1]/owner/repo")
    );
    assert_ne!(
        scmsync_endpoint("https://host.example:8443/owner/repo"),
        scmsync_endpoint("https://host.example/owner/repo")
    );
    assert_ne!(
        scmsync_endpoint("http://host.example:443/owner/repo"),
        scmsync_endpoint("http://host.example/owner/repo")
    );
    assert_ne!(
        scmsync_endpoint("http://host.example/owner/repo"),
        scmsync_endpoint("https://host.example/owner/repo")
    );
    assert_ne!(
        scmsync_endpoint("http://host.example:80/owner/repo"),
        scmsync_endpoint("https://host.example:443/owner/repo")
    );
    // Scheme and host fold case: the identity is
    // lowercased, so a mixed-case spelling still matches.
    assert_eq!(
        scmsync_endpoint("HTTPS://HOST.EXAMPLE/owner/repo"),
        scmsync_endpoint("https://host.example/owner/repo")
    );
    // A bare path names no host and no endpoint.
    assert_eq!(scmsync_endpoint("owner/repo"), ScmsyncEndpoint::BarePath);
    assert_eq!(scmsync_endpoint(""), ScmsyncEndpoint::BarePath);
}

/// A port with leading zeros names the same endpoint as its
/// numeric spelling: `:0443` is `:443`, `:080` is `:80`, and
/// `:08443` is `:8443` -- the parsed port is what compares,
/// never the original spelling.
#[test]
fn scmsync_endpoint_normalises_leading_zero_ports() {
    assert_eq!(
        scmsync_endpoint("https://host.example:0443/owner/repo"),
        scmsync_endpoint("https://host.example:443/owner/repo")
    );
    assert_eq!(
        scmsync_endpoint("https://host.example:0443/owner/repo"),
        scmsync_endpoint("https://host.example/owner/repo")
    );
    assert_eq!(
        scmsync_endpoint("http://host.example:080/owner/repo"),
        scmsync_endpoint("http://host.example:80/owner/repo")
    );
    assert_eq!(
        scmsync_endpoint("https://host.example:08443/owner/repo"),
        scmsync_endpoint("https://host.example:8443/owner/repo")
    );
    assert_ne!(
        scmsync_endpoint("https://host.example:0443/owner/repo"),
        scmsync_endpoint("https://host.example:8443/owner/repo")
    );
}

/// The binding verdict: only a proven match binds. A proven
/// mismatch names the client endpoint it proved; a missing
/// client identity -- no client, a malformed base, or a base
/// naming no endpoint -- is unproven, never a match.
#[test]
fn scmsync_endpoint_binding_verdicts() {
    assert_eq!(
        bind_scmsync_endpoint(
            "https://host.example:443",
            Some(ScmsyncEndpoint::Named(
                "https://host.example:443".to_string()
            ))
        ),
        ScmsyncBinding::Bound
    );
    assert_eq!(
        bind_scmsync_endpoint(
            "https://host.example:443",
            Some(ScmsyncEndpoint::Named(
                "https://other.example:443".to_string()
            ))
        ),
        ScmsyncBinding::Mismatch("https://other.example:443".to_string())
    );
    assert_eq!(
        bind_scmsync_endpoint("https://host.example:443", None),
        ScmsyncBinding::Unproven
    );
    assert_eq!(
        bind_scmsync_endpoint("https://host.example:443", Some(ScmsyncEndpoint::Malformed)),
        ScmsyncBinding::Unproven
    );
    assert_eq!(
        bind_scmsync_endpoint("https://host.example:443", Some(ScmsyncEndpoint::BarePath)),
        ScmsyncBinding::Unproven
    );
}
use crate::credential_policy::SshObsClient;
use crate::http::FakeHttpClient;
use geectl::gitea::PrCreateOptions;
use geectl::obs::MaintenanceIncidentPayload;

#[test]
fn display_reads_fix_the_origin_revision_and_limit() {
    let rev = "a".repeat(32);
    let request =
        PublicDisplayFile::new("devel:tools", "foo", "a?rev=other.spec", &rev, 42).unwrap();
    assert_eq!(
        request.url(),
        format!(
            "https://api.opensuse.org/public/source/devel:tools/foo/a%3Frev%3Dother.spec?rev={rev}"
        )
    );
    assert_eq!(request.limit(), 42);
    for project in [
        "https://private.invalid",
        "//private.invalid",
        "..",
        "a\\b",
        "%2e%2e",
        "x%2Fy",
        "a#b",
    ] {
        assert!(PublicDisplayFile::new(project, "foo", "a.spec", &rev, 42).is_none());
        assert!(PublicDisplayFile::new("devel", project, "a.spec", &rev, 42).is_none());
        assert!(PublicDisplayFile::new("devel", "foo", project, &rev, 42).is_none());
    }
    for (revision, limit) in [
        ("latest", 42),
        (rev.as_str(), 0),
        (rev.as_str(), 256 * 1024 + 1),
    ] {
        assert!(PublicDisplayFile::new("devel", "foo", "a.spec", revision, limit).is_none());
    }
}

#[test]
fn public_display_transport_is_anonymous_bounded_and_does_not_redirect() {
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpListener;
    use std::time::Duration;

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        for path in ["ok", "large", "redirect"] {
            let (mut socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            let mut lines = BufReader::new(&socket).lines().map(Result::unwrap);
            assert!(lines.next().unwrap().starts_with(&format!("GET /{path} ")));
            for header in lines.take_while(|line| !line.is_empty()) {
                let name = header.split(':').next().unwrap().to_ascii_lowercase();
                assert!(!matches!(
                    name.as_str(),
                    "authorization" | "cookie" | "proxy-authorization"
                ));
            }
            let status = if path == "redirect" {
                "302 Found"
            } else {
                "200 OK"
            };
            write!(socket, "HTTP/1.1 {status}\r\nLocation: http://{addr}/follow\r\nContent-Length: 3\r\nConnection: close\r\n\r\nabc").unwrap();
        }
        listener
    });
    let http = FakeHttpClient::new();
    let obs = crate::test_support::test_obs_client(&http);
    let gateway = GeectlObsGateway::new(&obs);
    let read = |path, limit| {
        gateway.public_display_bytes(&PublicDisplayFile {
            url: format!("http://{addr}/{path}"),
            limit,
        })
    };
    assert_eq!(read("ok", 3).as_deref(), Some(b"abc".as_slice()));
    assert!(read("large", 2).is_none());
    assert!(read("redirect", 3).is_none());
    let listener = server.join().unwrap();
    listener.set_nonblocking(true).unwrap();
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[test]
fn source_tree_pin_is_the_expanded_srcmd5_not_the_plain_listing() {
    // The plain listing's srcmd5 is the unexpanded revision:
    // a link target move leaves it (and the `_link` entry)
    // unchanged. The pin must be the expanded identity from
    // the expanded listing bound to that unexpanded revision,
    // for a link and for a server-side service alike, while
    // the files stay the plain listing's (the gate tree key
    // hashes those).
    let plain = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let expanded = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    for (label, plain_body, expanded_body) in [
        (
            "link",
            format!(
                "<directory name=\"foo\" rev=\"5\" vrev=\"1\" srcmd5=\"{plain}\"><entry name=\"_link\" md5=\"cccccccccccccccccccccccccccccccc\" size=\"100\" mtime=\"1700000000\"/><entry name=\"foo.changes\" md5=\"dddddddddddddddddddddddddddddddd\" size=\"100\" mtime=\"1700000000\"/><linkinfo project=\"devel:example\" package=\"foo\" srcmd5=\"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee\" baserev=\"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee\" xsrcmd5=\"{expanded}\" lsrcmd5=\"{plain}\"/></directory>"
            ),
            format!(
                "<directory name=\"foo\" rev=\"5\" vrev=\"1\" srcmd5=\"{expanded}\"><entry name=\"foo.spec\" md5=\"ffffffffffffffffffffffffffffffff\" size=\"100\" mtime=\"1700000000\"/><entry name=\"foo.changes\" md5=\"dddddddddddddddddddddddddddddddd\" size=\"100\" mtime=\"1700000000\"/><linkinfo project=\"devel:example\" package=\"foo\" srcmd5=\"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee\" baserev=\"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee\" xsrcmd5=\"{expanded}\" lsrcmd5=\"{plain}\"/></directory>"
            ),
        ),
        (
            "service",
            format!(
                "<directory name=\"foo\" rev=\"5\" vrev=\"1\" srcmd5=\"{plain}\"><entry name=\"_service\" md5=\"cccccccccccccccccccccccccccccccc\" size=\"100\" mtime=\"1700000000\"/><entry name=\"_service:tar_scm:foo.tar.gz\" md5=\"dddddddddddddddddddddddddddddddd\" size=\"100\" mtime=\"1700000000\"/><serviceinfo code=\"succeeded\" xsrcmd5=\"{expanded}\" lsrcmd5=\"{plain}\"/></directory>"
            ),
            format!(
                "<directory name=\"foo\" rev=\"5\" vrev=\"1\" srcmd5=\"{expanded}\"><entry name=\"_service\" md5=\"cccccccccccccccccccccccccccccccc\" size=\"100\" mtime=\"1700000000\"/><entry name=\"_service:tar_scm:foo.tar.gz\" md5=\"dddddddddddddddddddddddddddddddd\" size=\"100\" mtime=\"1700000000\"/><serviceinfo code=\"succeeded\" xsrcmd5=\"{expanded}\" lsrcmd5=\"{plain}\"/></directory>"
            ),
        ),
    ] {
        let http = FakeHttpClient::new()
            .with(
                "https://api.opensuse.org/source/home:alice/foo",
                &plain_body,
            )
            .with(
                &format!("https://api.opensuse.org/source/home:alice/foo?expand=1&rev={plain}"),
                &expanded_body,
            );
        let obs = crate::test_support::test_obs_client(&http);
        let gateway = GeectlObsGateway::new(&obs);
        let tree = gateway.source_tree("home:alice", "foo").unwrap();
        assert_eq!(tree.srcmd5.as_deref(), Some(expanded), "{label}");
        assert!(tree.expansion_floats, "{label}");
        assert!(
            tree.files.contains_key("_link") || tree.files.contains_key("_service"),
            "{label}: files stay the plain listing's: {:?}",
            tree.files
        );
        // The binding-validated expanded entries ride the
        // proven pin: the submitted tree's names, never the
        // plain `_link` override view.
        let expanded_files = tree
            .expanded_files
            .as_ref()
            .unwrap_or_else(|| panic!("{label}: proven expansion carries its entries"));
        assert!(!expanded_files.contains_key("_link"), "{label}");
        assert!(
            expanded_files.contains_key("foo.spec") || expanded_files.contains_key("_service"),
            "{label}: expanded entries: {expanded_files:?}"
        );
    }
}

#[test]
fn source_tree_pin_is_none_when_expansion_cannot_be_proved() {
    // A broken link, a running service, and a plain listing
    // whose srcmd5 is not a digest carry no expanded identity
    // a filing may pin: the pin is None (fail closed), never
    // the unexpanded srcmd5 dressed as expanded.
    let plain = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    for (label, body) in [
        (
            "broken link",
            format!(
                "<directory name=\"foo\" rev=\"5\" vrev=\"1\" srcmd5=\"{plain}\"><entry name=\"_link\" md5=\"cccccccccccccccccccccccccccccccc\" size=\"100\" mtime=\"1700000000\"/><linkinfo project=\"devel:example\" package=\"foo\" error=\"patch failed\"/></directory>"
            ),
        ),
        (
            "running service",
            format!(
                "<directory name=\"foo\" rev=\"5\" vrev=\"1\" srcmd5=\"{plain}\"><entry name=\"_service\" md5=\"cccccccccccccccccccccccccccccccc\" size=\"100\" mtime=\"1700000000\"/><serviceinfo code=\"running\" xsrcmd5=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\" lsrcmd5=\"{plain}\"/></directory>"
            ),
        ),
        (
            "garbage srcmd5",
            "<directory name=\"foo\" rev=\"5\" vrev=\"1\" srcmd5=\"not-a-digest\"><entry name=\"foo.spec\" md5=\"cccccccccccccccccccccccccccccccc\" size=\"100\" mtime=\"1700000000\"/></directory>"
                .to_string(),
        ),
    ] {
        let http = FakeHttpClient::new().with(
            "https://api.opensuse.org/source/home:alice/foo",
            &body,
        );
        let obs = crate::test_support::test_obs_client(&http);
        let gateway = GeectlObsGateway::new(&obs);
        if label == "garbage srcmd5" {
            // Geectl's parser already refuses a non-digest
            // srcmd5 as a malformed listing: fail closed at
            // the read, never a pin.
            assert!(gateway.source_tree("home:alice", "foo").is_err());
            continue;
        }
        let tree = gateway.source_tree("home:alice", "foo").unwrap();
        assert_eq!(tree.srcmd5, None, "{label}");
        assert!(!tree.files.is_empty(), "{label}");
    }
}

#[test]
fn source_tree_service_error_with_succeeded_code_carries_no_pin() {
    // A contradictory listing — service code `succeeded`
    // beside an error text — is not a settled service: the
    // stamp identity producer refuses it, so the daemon
    // capture must refuse it too, on the plain listing and
    // on the expanded one, or that shape appearing after
    // the stamp pins and files instead of escalating.
    let plain = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let expanded = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let settled = format!(
        "<directory name=\"foo\" rev=\"5\" vrev=\"1\" srcmd5=\"{plain}\"><entry name=\"_service\" md5=\"cccccccccccccccccccccccccccccccc\" size=\"100\" mtime=\"1700000000\"/><serviceinfo code=\"succeeded\" xsrcmd5=\"{expanded}\" lsrcmd5=\"{plain}\"/></directory>"
    );
    let errored_plain = format!(
        "<directory name=\"foo\" rev=\"5\" vrev=\"1\" srcmd5=\"{plain}\"><entry name=\"_service\" md5=\"cccccccccccccccccccccccccccccccc\" size=\"100\" mtime=\"1700000000\"/><serviceinfo code=\"succeeded\" xsrcmd5=\"{expanded}\" lsrcmd5=\"{plain}\"><error>boom</error></serviceinfo></directory>"
    );
    let expanded_body = |error: &str| {
        format!(
            "<directory name=\"foo\" rev=\"5\" vrev=\"1\" srcmd5=\"{expanded}\"><entry name=\"foo.spec\" md5=\"ffffffffffffffffffffffffffffffff\" size=\"100\" mtime=\"1700000000\"/><serviceinfo code=\"succeeded\" xsrcmd5=\"{expanded}\" lsrcmd5=\"{plain}\">{error}</serviceinfo></directory>"
        )
    };
    for (label, plain_body, expanded_body) in [
        ("plain error", errored_plain, expanded_body("")),
        (
            "expanded error",
            settled,
            expanded_body("<error>boom</error>"),
        ),
    ] {
        let http = FakeHttpClient::new()
            .with(
                "https://api.opensuse.org/source/home:alice/foo",
                &plain_body,
            )
            .with(
                &format!("https://api.opensuse.org/source/home:alice/foo?expand=1&rev={plain}"),
                &expanded_body,
            );
        let obs = crate::test_support::test_obs_client(&http);
        let gateway = GeectlObsGateway::new(&obs);
        let tree = gateway.source_tree("home:alice", "foo").unwrap();
        assert_eq!(tree.srcmd5, None, "{label}: no pin");
    }
}

#[test]
fn source_tree_service_entries_without_serviceinfo_read_expanded() {
    // A `_service` entry with no `<serviceinfo>` is still a
    // serviced package: the plain srcmd5 is the unexpanded
    // revision, never the pin. The plain listing names no
    // expanded identity, so even a settled expanded listing
    // bound to it proves no pin — a rerun before the first
    // expanded read is invisible to every leg.
    let plain = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let expanded = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let plain_body = format!(
        "<directory name=\"foo\" rev=\"5\" vrev=\"1\" srcmd5=\"{plain}\"><entry name=\"_service\" md5=\"cccccccccccccccccccccccccccccccc\" size=\"100\" mtime=\"1700000000\"/><entry name=\"_service:tar_scm:foo.tar.gz\" md5=\"dddddddddddddddddddddddddddddddd\" size=\"100\" mtime=\"1700000000\"/></directory>"
    );
    for (label, expanded_body, want) in [
        (
            "settled",
            format!(
                "<directory name=\"foo\" rev=\"5\" vrev=\"1\" srcmd5=\"{expanded}\"><entry name=\"_service\" md5=\"cccccccccccccccccccccccccccccccc\" size=\"100\" mtime=\"1700000000\"/><serviceinfo code=\"succeeded\" xsrcmd5=\"{expanded}\" lsrcmd5=\"{plain}\"/></directory>"
            ),
            None,
        ),
        (
            "running",
            format!(
                "<directory name=\"foo\" rev=\"5\" vrev=\"1\" srcmd5=\"{expanded}\"><entry name=\"_service\" md5=\"cccccccccccccccccccccccccccccccc\" size=\"100\" mtime=\"1700000000\"/><serviceinfo code=\"running\" xsrcmd5=\"{expanded}\" lsrcmd5=\"{plain}\"/></directory>"
            ),
            None,
        ),
        (
            "inconsistent",
            format!(
                "<directory name=\"foo\" rev=\"5\" vrev=\"1\" srcmd5=\"{expanded}\"><entry name=\"_service\" md5=\"cccccccccccccccccccccccccccccccc\" size=\"100\" mtime=\"1700000000\"/><serviceinfo code=\"succeeded\" xsrcmd5=\"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee\" lsrcmd5=\"{plain}\"/></directory>"
            ),
            None,
        ),
    ] {
        let http = FakeHttpClient::new()
            .with(
                "https://api.opensuse.org/source/home:alice/foo",
                &plain_body,
            )
            .with(
                &format!("https://api.opensuse.org/source/home:alice/foo?expand=1&rev={plain}"),
                &expanded_body,
            );
        let obs = crate::test_support::test_obs_client(&http);
        let gateway = GeectlObsGateway::new(&obs);
        let tree = gateway.source_tree("home:alice", "foo").unwrap();
        assert_eq!(tree.srcmd5.as_deref(), want, "{label}");
    }
}

#[test]
fn source_tree_pin_is_none_when_expanded_binding_contradicts() {
    // The expanded listing must bind to the plain listing's
    // revision in every binding it carries: one field naming
    // the plain revision does not excuse another naming a
    // different one — that listing expanded some other
    // revision, whatever its expanded identity happens to
    // equal. No pin, fail closed.
    let plain = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let expanded = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let other = "cccccccccccccccccccccccccccccccc";
    let link_plain = format!(
        "<directory name=\"foo\" rev=\"5\" vrev=\"1\" srcmd5=\"{plain}\"><entry name=\"_link\" md5=\"{other}\" size=\"100\" mtime=\"1700000000\"/><linkinfo project=\"devel:example\" package=\"foo\" xsrcmd5=\"{expanded}\" lsrcmd5=\"{plain}\"/></directory>"
    );
    let service_plain = format!(
        "<directory name=\"foo\" rev=\"5\" vrev=\"1\" srcmd5=\"{plain}\"><entry name=\"_service\" md5=\"{other}\" size=\"100\" mtime=\"1700000000\"/></directory>"
    );
    for (label, plain_body, expanded_body) in [
        (
            // Link binding names another revision; the
            // expanded identity equalling the plain revision
            // does not bind it.
            "link binding contradicts identity match",
            link_plain.clone(),
            format!(
                "<directory name=\"foo\" rev=\"5\" vrev=\"1\" srcmd5=\"{plain}\"><entry name=\"foo.spec\" md5=\"{other}\" size=\"100\" mtime=\"1700000000\"/><linkinfo project=\"devel:example\" package=\"foo\" xsrcmd5=\"{plain}\" lsrcmd5=\"{other}\"/></directory>"
            ),
        ),
        (
            // Service binding names another revision; its
            // expanded identity equalling the plain revision
            // does not bind it.
            "service binding contradicts identity match",
            service_plain.clone(),
            format!(
                "<directory name=\"foo\" rev=\"5\" vrev=\"1\" srcmd5=\"{plain}\"><entry name=\"_service\" md5=\"{other}\" size=\"100\" mtime=\"1700000000\"/><serviceinfo code=\"succeeded\" xsrcmd5=\"{plain}\" lsrcmd5=\"{other}\"/></directory>"
            ),
        ),
        (
            // Link and service bindings disagree with each
            // other: the matching one does not excuse the
            // contradicting one.
            "link and service bindings disagree",
            link_plain,
            format!(
                "<directory name=\"foo\" rev=\"5\" vrev=\"1\" srcmd5=\"{expanded}\"><entry name=\"foo.spec\" md5=\"{other}\" size=\"100\" mtime=\"1700000000\"/><linkinfo project=\"devel:example\" package=\"foo\" xsrcmd5=\"{expanded}\" lsrcmd5=\"{plain}\"/><serviceinfo code=\"succeeded\" xsrcmd5=\"{expanded}\" lsrcmd5=\"{other}\"/></directory>"
            ),
        ),
    ] {
        let http = FakeHttpClient::new()
            .with(
                "https://api.opensuse.org/source/home:alice/foo",
                &plain_body,
            )
            .with(
                &format!("https://api.opensuse.org/source/home:alice/foo?expand=1&rev={plain}"),
                &expanded_body,
            );
        let obs = crate::test_support::test_obs_client(&http);
        let gateway = GeectlObsGateway::new(&obs);
        let tree = gateway.source_tree("home:alice", "foo").unwrap();
        assert_eq!(tree.srcmd5, None, "{label}");
        assert_eq!(tree.expanded_files, None, "{label}: no proven entries");
    }
}

#[test]
fn source_tree_pin_is_none_when_plain_binding_contradicts() {
    // Every binding the plain listing carries must name
    // its own revision: a link or service binding naming
    // another revision means the listing's expansion
    // belongs to that revision, not the one whose files
    // stamp the tree. No pin, fail closed.
    let plain = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let expanded = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let other = "cccccccccccccccccccccccccccccccc";
    for (label, plain_body, expanded_body) in [
        (
            "link binding contradicts",
            format!(
                "<directory name=\"foo\" rev=\"5\" vrev=\"1\" srcmd5=\"{plain}\"><entry name=\"_link\" md5=\"{other}\" size=\"100\" mtime=\"1700000000\"/><linkinfo project=\"devel:example\" package=\"foo\" xsrcmd5=\"{expanded}\" lsrcmd5=\"{other}\"/></directory>"
            ),
            format!(
                "<directory name=\"foo\" rev=\"5\" vrev=\"1\" srcmd5=\"{expanded}\"><entry name=\"foo.spec\" md5=\"{other}\" size=\"100\" mtime=\"1700000000\"/><linkinfo project=\"devel:example\" package=\"foo\" xsrcmd5=\"{expanded}\" lsrcmd5=\"{plain}\"/></directory>"
            ),
        ),
        (
            "service binding contradicts",
            format!(
                "<directory name=\"foo\" rev=\"5\" vrev=\"1\" srcmd5=\"{plain}\"><entry name=\"_service\" md5=\"{other}\" size=\"100\" mtime=\"1700000000\"/><serviceinfo code=\"succeeded\" xsrcmd5=\"{expanded}\" lsrcmd5=\"{other}\"/></directory>"
            ),
            format!(
                "<directory name=\"foo\" rev=\"5\" vrev=\"1\" srcmd5=\"{expanded}\"><entry name=\"_service\" md5=\"{other}\" size=\"100\" mtime=\"1700000000\"/><serviceinfo code=\"succeeded\" xsrcmd5=\"{expanded}\" lsrcmd5=\"{plain}\"/></directory>"
            ),
        ),
    ] {
        let http = FakeHttpClient::new()
            .with(
                "https://api.opensuse.org/source/home:alice/foo",
                &plain_body,
            )
            .with(
                &format!("https://api.opensuse.org/source/home:alice/foo?expand=1&rev={plain}"),
                &expanded_body,
            );
        let obs = crate::test_support::test_obs_client(&http);
        let gateway = GeectlObsGateway::new(&obs);
        let tree = gateway.source_tree("home:alice", "foo").unwrap();
        assert_eq!(tree.srcmd5, None, "{label}");
        assert!(tree.expansion_floats, "{label}");
    }
}

#[test]
fn source_tree_pin_is_none_when_expansion_moves_during_capture() {
    // The pin must name the expansion the stamped plain
    // listing was captured against: a link target move or
    // service rerun between the plain read and the expanded
    // read leaves the plain listing (and the gate tree key
    // over it) unchanged, so an unbracketed capture pins an
    // expanded tree nobody checked. The expanded identity
    // is read on both sides of the stamped listing and the
    // two must agree, or there is no pin.
    let plain = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let checked = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let moved = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
    let plain_body = format!(
        "<directory name=\"foo\" rev=\"5\" vrev=\"1\" srcmd5=\"{plain}\"><entry name=\"_link\" md5=\"cccccccccccccccccccccccccccccccc\" size=\"100\" mtime=\"1700000000\"/><entry name=\"foo.changes\" md5=\"dddddddddddddddddddddddddddddddd\" size=\"100\" mtime=\"1700000000\"/><linkinfo project=\"devel:example\" package=\"foo\" xsrcmd5=\"{checked}\" lsrcmd5=\"{plain}\"/></directory>"
    );
    let expanded_body = |identity: &str| {
        format!(
            "<directory name=\"foo\" rev=\"5\" vrev=\"1\" srcmd5=\"{identity}\"><entry name=\"foo.spec\" md5=\"ffffffffffffffffffffffffffffffff\" size=\"100\" mtime=\"1700000000\"/><linkinfo project=\"devel:example\" package=\"foo\" xsrcmd5=\"{identity}\" lsrcmd5=\"{plain}\"/></directory>"
        )
    };
    let expanded_url =
        format!("https://api.opensuse.org/source/home:alice/foo?expand=1&rev={plain}");
    // Expansion moves during capture: no pin.
    let http = FakeHttpClient::new()
        .with(
            "https://api.opensuse.org/source/home:alice/foo",
            &plain_body,
        )
        .with_sequence(
            &expanded_url,
            &[&expanded_body(checked), &expanded_body(moved)],
        );
    let obs = crate::test_support::test_obs_client(&http);
    let gateway = GeectlObsGateway::new(&obs);
    let tree = gateway.source_tree("home:alice", "foo").unwrap();
    assert_eq!(tree.srcmd5, None, "moved expansion carries no pin");
    assert_eq!(tree.expanded_files, None, "moved expansion: no entries");
    assert!(tree.files.contains_key("_link"));
    // Expansion moves before the first expanded read: the
    // plain listing's linkinfo names the checked identity,
    // both expanded reads return the moved one, and the
    // plain re-read stands still — the bracket alone sees
    // no move, so the plain listing's link identity must
    // agree with the captured pin or there is no pin.
    let http = FakeHttpClient::new()
        .with(
            "https://api.opensuse.org/source/home:alice/foo",
            &plain_body,
        )
        .with(&expanded_url, &expanded_body(moved));
    let obs = crate::test_support::test_obs_client(&http);
    let gateway = GeectlObsGateway::new(&obs);
    let tree = gateway.source_tree("home:alice", "foo").unwrap();
    assert_eq!(
        tree.srcmd5, None,
        "expansion moved before the first expanded read carries no pin"
    );
    // The expanded listing's own link identity contradicts
    // its srcmd5: two expanded identities prove neither.
    let contradicting = format!(
        "<directory name=\"foo\" rev=\"5\" vrev=\"1\" srcmd5=\"{checked}\"><entry name=\"foo.spec\" md5=\"ffffffffffffffffffffffffffffffff\" size=\"100\" mtime=\"1700000000\"/><linkinfo project=\"devel:example\" package=\"foo\" xsrcmd5=\"{moved}\" lsrcmd5=\"{plain}\"/></directory>"
    );
    let http = FakeHttpClient::new()
        .with(
            "https://api.opensuse.org/source/home:alice/foo",
            &plain_body,
        )
        .with(&expanded_url, &contradicting);
    let obs = crate::test_support::test_obs_client(&http);
    let gateway = GeectlObsGateway::new(&obs);
    let tree = gateway.source_tree("home:alice", "foo").unwrap();
    assert_eq!(
        tree.srcmd5, None,
        "expanded listing naming two identities carries no pin"
    );
    // Equal expanded identities with differing entry maps:
    // inconsistent capture, rejected whole — no pin kept
    // with the entries dropped.
    let differing = format!(
        "<directory name=\"foo\" rev=\"5\" vrev=\"1\" srcmd5=\"{checked}\"><entry name=\"foo.spec\" md5=\"ffffffffffffffffffffffffffffffff\" size=\"100\" mtime=\"1700000000\"/><entry name=\"fix.patch\" md5=\"99999999999999999999999999999999\" size=\"100\" mtime=\"1700000000\"/><linkinfo project=\"devel:example\" package=\"foo\" xsrcmd5=\"{checked}\" lsrcmd5=\"{plain}\"/></directory>"
    );
    let http = FakeHttpClient::new()
        .with(
            "https://api.opensuse.org/source/home:alice/foo",
            &plain_body,
        )
        .with_sequence(&expanded_url, &[&expanded_body(checked), &differing]);
    let obs = crate::test_support::test_obs_client(&http);
    let gateway = GeectlObsGateway::new(&obs);
    let tree = gateway.source_tree("home:alice", "foo").unwrap();
    assert_eq!(
        tree.srcmd5, None,
        "equal identities, differing entries: no pin"
    );
    assert_eq!(
        tree.expanded_files, None,
        "inconsistent capture: no entries"
    );
    // Expansion stable across capture: the pin is that
    // identity.
    let http = FakeHttpClient::new()
        .with(
            "https://api.opensuse.org/source/home:alice/foo",
            &plain_body,
        )
        .with(&expanded_url, &expanded_body(checked));
    let obs = crate::test_support::test_obs_client(&http);
    let gateway = GeectlObsGateway::new(&obs);
    let tree = gateway.source_tree("home:alice", "foo").unwrap();
    assert_eq!(tree.srcmd5.as_deref(), Some(checked));
    assert!(
        tree.expanded_files
            .as_ref()
            .is_some_and(|files| files.contains_key("foo.spec")),
        "stable expansion carries its entries"
    );
    // Plain listing moves during capture: no pin, even
    // when the expansion stands still.
    let moved_plain = format!(
        "<directory name=\"foo\" rev=\"6\" vrev=\"1\" srcmd5=\"{moved}\"><entry name=\"_link\" md5=\"cccccccccccccccccccccccccccccccc\" size=\"100\" mtime=\"1700000000\"/><linkinfo project=\"devel:example\" package=\"foo\" xsrcmd5=\"{checked}\" lsrcmd5=\"{moved}\"/></directory>"
    );
    let http = FakeHttpClient::new()
        .with_sequence(
            "https://api.opensuse.org/source/home:alice/foo",
            &[&plain_body, &moved_plain],
        )
        .with(&expanded_url, &expanded_body(checked));
    let obs = crate::test_support::test_obs_client(&http);
    let gateway = GeectlObsGateway::new(&obs);
    let tree = gateway.source_tree("home:alice", "foo").unwrap();
    assert_eq!(tree.srcmd5, None, "moved plain listing carries no pin");
}

#[test]
fn source_tree_pin_is_none_when_plain_listing_names_no_identity() {
    // A floating expansion pins only when the plain listing
    // itself names the expanded identity: a `_link` with no
    // `<linkinfo>`, a `_service` with no `<serviceinfo>`, and
    // a `<linkinfo>` without `xsrcmd5` name none, so a
    // retarget or rerun before the first expanded read is
    // invisible to every leg — both expanded reads return
    // the moved identity and the plain re-read stands still.
    // No pin, fail closed, never the moved identity.
    let plain = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let moved = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
    for (label, plain_body, expanded_body) in [
        (
            "link without linkinfo",
            format!(
                "<directory name=\"foo\" rev=\"5\" vrev=\"1\" srcmd5=\"{plain}\"><entry name=\"_link\" md5=\"cccccccccccccccccccccccccccccccc\" size=\"100\" mtime=\"1700000000\"/></directory>"
            ),
            format!(
                "<directory name=\"foo\" rev=\"5\" vrev=\"1\" srcmd5=\"{moved}\"><entry name=\"foo.spec\" md5=\"ffffffffffffffffffffffffffffffff\" size=\"100\" mtime=\"1700000000\"/><linkinfo project=\"devel:example\" package=\"foo\" xsrcmd5=\"{moved}\" lsrcmd5=\"{plain}\"/></directory>"
            ),
        ),
        (
            "service without serviceinfo",
            format!(
                "<directory name=\"foo\" rev=\"5\" vrev=\"1\" srcmd5=\"{plain}\"><entry name=\"_service\" md5=\"cccccccccccccccccccccccccccccccc\" size=\"100\" mtime=\"1700000000\"/><entry name=\"_service:tar_scm:foo.tar.gz\" md5=\"dddddddddddddddddddddddddddddddd\" size=\"100\" mtime=\"1700000000\"/></directory>"
            ),
            format!(
                "<directory name=\"foo\" rev=\"5\" vrev=\"1\" srcmd5=\"{moved}\"><entry name=\"_service\" md5=\"cccccccccccccccccccccccccccccccc\" size=\"100\" mtime=\"1700000000\"/><serviceinfo code=\"succeeded\" xsrcmd5=\"{moved}\" lsrcmd5=\"{plain}\"/></directory>"
            ),
        ),
        (
            "linkinfo without xsrcmd5",
            format!(
                "<directory name=\"foo\" rev=\"5\" vrev=\"1\" srcmd5=\"{plain}\"><entry name=\"_link\" md5=\"cccccccccccccccccccccccccccccccc\" size=\"100\" mtime=\"1700000000\"/><linkinfo project=\"devel:example\" package=\"foo\" lsrcmd5=\"{plain}\"/></directory>"
            ),
            format!(
                "<directory name=\"foo\" rev=\"5\" vrev=\"1\" srcmd5=\"{moved}\"><entry name=\"foo.spec\" md5=\"ffffffffffffffffffffffffffffffff\" size=\"100\" mtime=\"1700000000\"/><linkinfo project=\"devel:example\" package=\"foo\" xsrcmd5=\"{moved}\" lsrcmd5=\"{plain}\"/></directory>"
            ),
        ),
    ] {
        let http = FakeHttpClient::new()
            .with(
                "https://api.opensuse.org/source/home:alice/foo",
                &plain_body,
            )
            .with(
                &format!("https://api.opensuse.org/source/home:alice/foo?expand=1&rev={plain}"),
                &expanded_body,
            );
        let obs = crate::test_support::test_obs_client(&http);
        let gateway = GeectlObsGateway::new(&obs);
        let tree = gateway.source_tree("home:alice", "foo").unwrap();
        assert_eq!(tree.srcmd5, None, "{label}");
        assert!(tree.expansion_floats, "{label}");
        assert!(!tree.files.is_empty(), "{label}");
    }
}

#[test]
fn source_tree_binding_mismatch_carries_no_pin_but_transient_errors() {
    // Geectl rejects an expanded listing whose binding names
    // another revision, or carries no binding, before the
    // gateway sees it: that permanent contradiction carries
    // no pin (the submitter drops stale), told by geectl's
    // typed signal. A transient 5xx on the same read is a
    // failed read the caller defers on, never a no-pin.
    let plain = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let moved = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
    let other = "cccccccccccccccccccccccccccccccc";
    let plain_body = format!(
        "<directory name=\"foo\" rev=\"5\" vrev=\"1\" srcmd5=\"{plain}\"><entry name=\"_link\" md5=\"{other}\" size=\"100\" mtime=\"1700000000\"/><linkinfo project=\"devel:example\" package=\"foo\" xsrcmd5=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\" lsrcmd5=\"{plain}\"/></directory>"
    );
    let expanded_url =
        format!("https://api.opensuse.org/source/home:alice/foo?expand=1&rev={plain}");
    for (label, expanded_body) in [
        (
            "contradicting binding",
            format!(
                "<directory name=\"foo\" rev=\"5\" vrev=\"1\" srcmd5=\"{moved}\"><entry name=\"foo.spec\" md5=\"{other}\" size=\"100\" mtime=\"1700000000\"/><linkinfo project=\"devel:example\" package=\"foo\" xsrcmd5=\"{moved}\" lsrcmd5=\"{other}\"/></directory>"
            ),
        ),
        (
            "no binding",
            format!(
                "<directory name=\"foo\" rev=\"5\" vrev=\"1\" srcmd5=\"{moved}\"><entry name=\"foo.spec\" md5=\"{other}\" size=\"100\" mtime=\"1700000000\"/></directory>"
            ),
        ),
    ] {
        let http = FakeHttpClient::new()
            .with(
                "https://api.opensuse.org/source/home:alice/foo",
                &plain_body,
            )
            .with(&expanded_url, &expanded_body);
        let obs = crate::test_support::test_obs_client(&http);
        let gateway = GeectlObsGateway::new(&obs);
        let tree = gateway.source_tree("home:alice", "foo").unwrap();
        assert_eq!(tree.srcmd5, None, "{label}");
        assert_eq!(tree.expanded_files, None, "{label}: mismatch, no entries");
    }
    let http = FakeHttpClient::new()
        .with(
            "https://api.opensuse.org/source/home:alice/foo",
            &plain_body,
        )
        .with_status(&expanded_url, 500, "server error");
    let obs = crate::test_support::test_obs_client(&http);
    let gateway = GeectlObsGateway::new(&obs);
    assert!(
        gateway.source_tree("home:alice", "foo").is_err(),
        "transient 5xx defers, never no-pin"
    );
}

#[test]
fn pin_digest_shapes_are_exact_hex_lengths() {
    // A pin proves a tree only in its exact digest shape:
    // 32 hex digits for an expanded srcmd5, 40 for a head
    // commit. Short, long, and non-hex values prove
    // nothing, whatever a listing echoes.
    assert!(is_srcmd5_digest("0123456789abcdef0123456789abcdef"));
    assert!(is_srcmd5_digest("0123456789ABCDEF0123456789ABCDEF"));
    assert!(!is_srcmd5_digest("0123456789abcdef0123456789abcde"));
    assert!(!is_srcmd5_digest("0123456789abcdef0123456789abcdef0"));
    assert!(!is_srcmd5_digest("0123456789abcdef0123456789abcdeg"));
    assert!(!is_srcmd5_digest(""));
    assert!(is_commit_sha("0123456789abcdef0123456789abcdef01234567"));
    assert!(is_commit_sha(
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
    ));
    assert!(!is_commit_sha("0123456789abcdef0123456789abcdef"));
    assert!(!is_commit_sha("0123456789abcdef0123456789abcdef012345678"));
    assert!(!is_commit_sha("not-a-sha"));
}

#[test]
fn source_tree_plain_package_pins_its_own_srcmd5() {
    // No link, no service: the plain listing's srcmd5 is
    // the expanded identity, the pin is that digest, and
    // the expansion does not float — a numeric binding
    // freezes this tree.
    let plain = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let body = format!(
        "<directory name=\"foo\" rev=\"5\" vrev=\"1\" srcmd5=\"{plain}\"><entry name=\"foo.spec\" md5=\"cccccccccccccccccccccccccccccccc\" size=\"100\" mtime=\"1700000000\"/><entry name=\"foo.changes\" md5=\"dddddddddddddddddddddddddddddddd\" size=\"100\" mtime=\"1700000000\"/></directory>"
    );
    let http = FakeHttpClient::new().with("https://api.opensuse.org/source/home:alice/foo", &body);
    let obs = crate::test_support::test_obs_client(&http);
    let gateway = GeectlObsGateway::new(&obs);
    let tree = gateway.source_tree("home:alice", "foo").unwrap();
    assert_eq!(tree.srcmd5.as_deref(), Some(plain));
    assert!(!tree.expansion_floats);
    assert_eq!(tree.expanded_files, None, "plain tree needs no expansion");
    assert_eq!(tree.files.len(), 2);
}

#[test]
fn gitea_branch_tree_reads_files_at_the_head_it_reports() {
    // The files and the head come from one read: the tree
    // is read at the head commit, non-blob entries are not
    // files, and the reported head is the commit the
    // filing pins. A head that is not a commit SHA, and a
    // gateway with no Gitea arm, refuse instead of
    // reporting a pin nothing can judge.
    let head = crate::test_support::TEST_GITEA_HEAD_SHA;
    let blob = "e9d88efa9ba08b057d39be1afbb3a08e1f0d448f";
    let http = FakeHttpClient::new()
        .with(
            "https://src.opensuse.org/api/v1/repos/pool/foo/branches/factory",
            &format!(
                r#"{{"name": "factory", "commit": {{"id": "{head}"}}, "protected": false}}"#
            ),
        )
        .with(
            &format!(
                "https://src.opensuse.org/api/v1/repos/pool/foo/git/trees/{head}?recursive=1"
            ),
            &format!(
                r#"{{"sha": "{head}", "tree": [{{"path": "foo.spec", "mode": "100644", "type": "blob", "size": 1, "sha": "{blob}"}}, {{"path": "sub", "mode": "040000", "type": "tree", "sha": "{blob}"}}], "truncated": false, "total_count": 2}}"#
            ),
        );
    let obs = crate::test_support::test_obs_client(&http);
    let gitea = GiteaClient::with_base(
        &http,
        "https://src.opensuse.org",
        geectl::auth::Credentials::Bearer {
            token: "test-token".into(),
        },
    )
    .expect("gitea client");
    let gateway = GeectlObsGateway::new(&obs).with_gitea(&gitea);
    let tree = gateway.gitea_branch_tree("pool", "foo", "factory").unwrap();
    assert_eq!(tree.head_sha, head);
    assert_eq!(
        tree.files,
        BTreeMap::from([("foo.spec".to_string(), blob.to_string())])
    );

    let http = FakeHttpClient::new().with(
        "https://src.opensuse.org/api/v1/repos/pool/foo/branches/factory",
        r#"{"name": "factory", "commit": {"id": "not-a-sha"}, "protected": false}"#,
    );
    let obs = crate::test_support::test_obs_client(&http);
    let gitea = GiteaClient::with_base(
        &http,
        "https://src.opensuse.org",
        geectl::auth::Credentials::Bearer {
            token: "test-token".into(),
        },
    )
    .expect("gitea client");
    let gateway = GeectlObsGateway::new(&obs).with_gitea(&gitea);
    let err = gateway
        .gitea_branch_tree("pool", "foo", "factory")
        .unwrap_err();
    assert!(err.to_string().contains("not a commit SHA"), "{err}");

    let http = FakeHttpClient::new();
    let obs = crate::test_support::test_obs_client(&http);
    let gateway = GeectlObsGateway::new(&obs);
    assert!(
        gateway.gitea_branch_tree("pool", "foo", "factory").is_err(),
        "no Gitea arm, no head pin"
    );
}

#[test]
fn for_instance_routes_reads_through_the_instance_client() {
    let http = FakeHttpClient::new()
        .with(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.spec",
            "default spec",
        )
        .with(
            "https://api.suse.example/source/SUSE:SLE-15-SP6/foo/foo.spec",
            "suse spec",
        );
    let default_obs = crate::test_support::test_obs_client(&http);
    let mut clients = std::collections::HashMap::new();
    clients.insert(
        "default".to_string(),
        (
            geectl::obs::OBS_API_BASE.to_string(),
            crate::test_support::test_obs_client(&http),
        ),
    );
    clients.insert(
        "suse".to_string(),
        (
            "https://api.suse.example".to_string(),
            crate::test_support::test_obs_client_with_base(&http, "https://api.suse.example"),
        ),
    );
    let gateway = GeectlObsGateway::from_instance_clients(
        &default_obs,
        clients
            .iter()
            .map(|(alias, (url, client))| (alias.clone(), url.clone(), true, client)),
        Some(("default".to_string(), true)),
        None,
    );
    assert_eq!(
        gateway
            .for_instance("suse")
            .unwrap()
            .source_file("SUSE:SLE-15-SP6", "foo", "foo.spec", None)
            .unwrap(),
        "suse spec"
    );
    assert_eq!(
        gateway
            .for_instance("default")
            .unwrap()
            .source_file("openSUSE:Factory", "foo", "foo.spec", None)
            .unwrap(),
        "default spec"
    );
    // An unlabeled entry files through the default instance's client.
    assert_eq!(
        gateway
            .for_instance("")
            .unwrap()
            .source_file("openSUSE:Factory", "foo", "foo.spec", None)
            .unwrap(),
        "default spec"
    );
}

#[test]
fn for_instance_on_a_view_answers_for_its_own_alias() {
    // A view is its instance's client: asked about its own
    // alias it answers itself, like `resolve_instance` does;
    // asked about another alias it errors instead of filing
    // through the wrong instance.
    let http = FakeHttpClient::new()
        .with(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.spec",
            "default spec",
        )
        .with(
            "https://api.suse.example/source/SUSE:SLE-15-SP6/foo/foo.spec",
            "suse spec",
        );
    let default_obs = crate::test_support::test_obs_client(&http);
    let mut clients = std::collections::HashMap::new();
    clients.insert(
        "default".to_string(),
        (
            geectl::obs::OBS_API_BASE.to_string(),
            crate::test_support::test_obs_client(&http),
        ),
    );
    clients.insert(
        "suse".to_string(),
        (
            "https://api.suse.example".to_string(),
            crate::test_support::test_obs_client_with_base(&http, "https://api.suse.example"),
        ),
    );
    let gateway = GeectlObsGateway::from_instance_clients(
        &default_obs,
        clients
            .iter()
            .map(|(alias, (url, client))| (alias.clone(), url.clone(), true, client)),
        Some(("default".to_string(), true)),
        None,
    );
    let view = gateway.for_instance("suse").unwrap();
    assert_eq!(
        view.for_instance("suse")
            .unwrap()
            .source_file("SUSE:SLE-15-SP6", "foo", "foo.spec", None)
            .unwrap(),
        "suse spec"
    );
    // The suse view is not the default instance: default
    // work asked of it is a misroute, not an answer.
    assert!(view.for_instance("").is_err());
    assert!(view.for_instance("default").is_err());
    assert!(view.for_instance("missing").is_err());
}

#[test]
fn maintenance_gitea_client_attaches_to_every_instance_view() {
    // The maintenance Gitea client attaches to every view:
    // a production view that is not the filing alias reads
    // through it instead of deferring for a missing arm —
    // for the login, which names no foreign coordinates. A
    // scmsync read is bound to its URL's endpoint instead
    // (see the `scmsync_foreign_host_*` tests), so the
    // attachment alone never serves another server's repos.
    let http = FakeHttpClient::new().with(
        "https://src.opensuse.org/api/v1/user",
        r#"{"login": "scarabeus_iv", "full_name": "Tomas Chvatal", "email": "tomas.chvatal@gmail.com"}"#,
    );
    let default_obs = crate::test_support::test_obs_client(&http);
    let mut clients = std::collections::HashMap::new();
    clients.insert(
        "default".to_string(),
        (
            geectl::obs::OBS_API_BASE.to_string(),
            crate::test_support::test_obs_client(&http),
        ),
    );
    clients.insert(
        "suse".to_string(),
        (
            "https://api.suse.example".to_string(),
            crate::test_support::test_obs_client_with_base(&http, "https://api.suse.example"),
        ),
    );
    let gitea = GiteaClient::with_base(
        &http,
        "https://src.opensuse.org",
        geectl::auth::Credentials::Bearer {
            token: "test-token".into(),
        },
    )
    .expect("gitea client");
    let gateway = GeectlObsGateway::from_instance_clients(
        &default_obs,
        clients
            .iter()
            .map(|(alias, (url, client))| (alias.clone(), url.clone(), true, client)),
        Some(("default".to_string(), true)),
        Some(&gitea),
    );
    assert_eq!(
        gateway.for_instance("suse").unwrap().gitea_login().unwrap(),
        "scarabeus_iv"
    );
}

#[test]
fn gitea_branch_files_rejects_a_head_that_is_not_a_commit_sha() {
    // The files-only reader shares the tree reader's head
    // validation: a head `gitea_branch_tree` rejects must
    // not slip through `gitea_branch_files`.
    let http = FakeHttpClient::new().with(
        "https://src.opensuse.org/api/v1/repos/pool/foo/branches/factory",
        r#"{"name": "factory", "commit": {"id": "not-a-sha"}, "protected": false}"#,
    );
    let obs = crate::test_support::test_obs_client(&http);
    let gitea = GiteaClient::with_base(
        &http,
        "https://src.opensuse.org",
        geectl::auth::Credentials::Bearer {
            token: "tok".into(),
        },
    )
    .expect("gitea client");
    let gateway = GeectlObsGateway::new(&obs).with_gitea(&gitea);
    let err = gateway
        .gitea_branch_files("pool", "foo", "factory")
        .unwrap_err();
    assert!(err.to_string().contains("not a commit SHA"), "{err}");
}

#[test]
fn gitea_branch_files_reads_a_paged_tree_complete() {
    // Page one is truncated with one of two entries; the
    // complete read follows the page and stamps both files,
    // where the page-one read refused the cut listing.
    let sha = "d0c6c7f90b3073d4768ae8eebb4fb2431e467c4173b0540ff17b29443bede98d";
    let blob = "e9d88efa9ba08b057d39be1afbb3a08e1f0d448fc2ea79c000cd8f1e8a972afd";
    let http = FakeHttpClient::new()
        .with(
            "https://src.opensuse.org/api/v1/repos/pool/foo/branches/factory",
            &format!(
                r#"{{"name": "factory", "commit": {{"id": "{sha}"}}, "protected": false}}"#
            ),
        )
        .with(
            &format!(
                "https://src.opensuse.org/api/v1/repos/pool/foo/git/trees/{sha}?recursive=1"
            ),
            &format!(
                r#"{{"sha": "{sha}", "tree": [{{"path": "foo.spec", "mode": "100644", "type": "blob", "size": 1, "sha": "{blob}"}}], "truncated": true, "total_count": 2}}"#
            ),
        )
        .with(
            &format!(
                "https://src.opensuse.org/api/v1/repos/pool/foo/git/trees/{sha}?recursive=1&page=2"
            ),
            &format!(
                r#"{{"sha": "{sha}", "tree": [{{"path": "foo.changes", "mode": "100644", "type": "blob", "size": 1, "sha": "{blob}"}}], "truncated": false, "total_count": 2}}"#
            ),
        );
    let obs = crate::test_support::test_obs_client(&http);
    let gitea = GiteaClient::with_base(
        &http,
        "https://src.opensuse.org",
        geectl::auth::Credentials::Bearer {
            token: "token".into(),
        },
    )
    .expect("gitea client");
    let gateway = GeectlObsGateway::new(&obs).with_gitea(&gitea);
    let files = gateway
        .gitea_branch_files("pool", "foo", "factory")
        .unwrap();
    assert_eq!(
        files,
        BTreeMap::from([
            ("foo.changes".to_string(), blob.to_string()),
            ("foo.spec".to_string(), blob.to_string()),
        ])
    );
}

#[test]
fn resolve_instance_reports_the_routed_alias_and_defaultness() {
    // The routing answer, not just the read through it: a
    // named alias resolves to itself and is not the default,
    // the filing alias resolves to itself and is, an unlabeled
    // entry resolves to the filing alias, and a view answers
    // with the instance it was resolved for, whatever label it
    // is asked about.
    let http = FakeHttpClient::new();
    let default_obs = crate::test_support::test_obs_client(&http);
    let mut clients = std::collections::HashMap::new();
    clients.insert(
        "default".to_string(),
        (
            geectl::obs::OBS_API_BASE.to_string(),
            crate::test_support::test_obs_client(&http),
        ),
    );
    clients.insert(
        "suse".to_string(),
        (
            "https://api.suse.example".to_string(),
            crate::test_support::test_obs_client_with_base(&http, "https://api.suse.example"),
        ),
    );
    let gateway = GeectlObsGateway::from_instance_clients(
        &default_obs,
        clients
            .iter()
            .map(|(alias, (url, client))| (alias.clone(), url.clone(), true, client)),
        Some(("default".to_string(), true)),
        None,
    );
    assert_eq!(
        gateway.resolve_instance("suse").unwrap(),
        ResolvedInstance {
            alias: "suse".to_string(),
            alias_configured: true,
            is_default: false,
            url: "https://api.suse.example".to_string(),
        }
    );
    assert_eq!(
        gateway.resolve_instance("default").unwrap(),
        ResolvedInstance {
            alias: "default".to_string(),
            alias_configured: true,
            is_default: true,
            url: geectl::obs::OBS_API_BASE.to_string(),
        }
    );
    assert_eq!(
        gateway.resolve_instance("").unwrap(),
        ResolvedInstance {
            alias: "default".to_string(),
            alias_configured: true,
            is_default: true,
            url: geectl::obs::OBS_API_BASE.to_string(),
        }
    );
    // A view answers only its own label: the non-default
    // suse view refuses `default`, the default view refuses
    // `suse` — never the stamped resolution for a misroute.
    assert!(
        gateway
            .for_instance("suse")
            .unwrap()
            .resolve_instance("default")
            .is_err()
    );
    assert!(
        gateway
            .for_instance("")
            .unwrap()
            .resolve_instance("suse")
            .is_err()
    );
    assert_eq!(
        gateway
            .for_instance("suse")
            .unwrap()
            .resolve_instance("suse")
            .unwrap()
            .alias,
        "suse"
    );
    let err = match gateway.resolve_instance("missing") {
        Ok(resolved) => panic!("resolve_instance routed an alias with no client: {resolved:?}"),
        Err(err) => err,
    };
    assert_eq!(err.kind(), ErrorKind::ConfigError);
    assert!(
        err.to_string()
            .contains("no OBS client for instance \"missing\""),
        "wrong refusal: {err}"
    );
}

#[test]
fn resolve_instance_on_a_named_filing_alias() {
    // The filing alias is `suse`: an unlabeled entry resolves
    // to it, and a view literally named `default` on another
    // URL is not the default instance.
    let http = FakeHttpClient::new();
    let default_obs = crate::test_support::test_obs_client(&http);
    let mut clients = std::collections::HashMap::new();
    clients.insert(
        "default".to_string(),
        (
            geectl::obs::OBS_API_BASE.to_string(),
            crate::test_support::test_obs_client(&http),
        ),
    );
    clients.insert(
        "suse".to_string(),
        (
            "https://api.suse.example".to_string(),
            crate::test_support::test_obs_client_with_base(&http, "https://api.suse.example"),
        ),
    );
    let gateway = GeectlObsGateway::from_instance_clients(
        &default_obs,
        clients
            .iter()
            .map(|(alias, (url, client))| (alias.clone(), url.clone(), true, client)),
        Some(("suse".to_string(), true)),
        None,
    );
    assert_eq!(
        gateway.resolve_instance("").unwrap(),
        ResolvedInstance {
            alias: "suse".to_string(),
            alias_configured: true,
            is_default: true,
            url: "https://api.suse.example".to_string(),
        }
    );
    assert_eq!(
        gateway.resolve_instance("default").unwrap(),
        ResolvedInstance {
            alias: "default".to_string(),
            alias_configured: true,
            is_default: false,
            url: geectl::obs::OBS_API_BASE.to_string(),
        }
    );
    assert_eq!(
        gateway.resolve_instance("suse").unwrap(),
        ResolvedInstance {
            alias: "suse".to_string(),
            alias_configured: true,
            is_default: true,
            url: "https://api.suse.example".to_string(),
        }
    );
    // The literal `default` view is not the filing
    // instance here: an empty label asked of it errors,
    // its own alias answers.
    assert!(
        gateway
            .for_instance("default")
            .unwrap()
            .resolve_instance("")
            .is_err()
    );
    assert_eq!(
        gateway
            .for_instance("default")
            .unwrap()
            .resolve_instance("default")
            .unwrap()
            .alias,
        "default"
    );
    // The filing-alias view answers the empty label: an
    // unlabeled entry resolved to it.
    assert_eq!(
        gateway
            .for_instance("")
            .unwrap()
            .resolve_instance("")
            .unwrap()
            .alias,
        "suse"
    );
}

#[test]
fn resolve_instance_on_a_single_client_gateway() {
    let http = FakeHttpClient::new();
    let obs = crate::test_support::test_obs_client(&http);
    let gateway = GeectlObsGateway::new(&obs);
    // One client only: it IS the default client, so the empty
    // label and the `default` label both resolve to it. The
    // URL is empty: this gateway never pinned one, and a
    // resolution reports no URL it did not verify.
    assert_eq!(
        gateway.resolve_instance("").unwrap(),
        ResolvedInstance {
            alias: "default".to_string(),
            alias_configured: false,
            is_default: true,
            url: String::new(),
        }
    );
    assert_eq!(
        gateway.resolve_instance("default").unwrap(),
        ResolvedInstance {
            alias: "default".to_string(),
            alias_configured: false,
            is_default: true,
            url: String::new(),
        }
    );
    let err = match gateway.resolve_instance("suse") {
        Ok(resolved) => {
            panic!("resolve_instance routed a tagged entry through the single client: {resolved:?}")
        }
        Err(err) => err,
    };
    assert_eq!(err.kind(), ErrorKind::ConfigError);
    assert!(
        err.to_string()
            .contains("no OBS client for instance \"suse\""),
        "wrong refusal: {err}"
    );
}

#[test]
fn resolve_instance_preserves_whether_default_alias_is_configured() {
    // A synthesized `default` (the effective URL's instance,
    // no `[instances]` entry) resolves with
    // `alias_configured: false`, from its view and from the
    // root alike; a literally configured `default` resolves
    // true. Credential selection keys the `_DEFAULT` scope
    // on this flag.
    let http = FakeHttpClient::new();
    let default_obs = crate::test_support::test_obs_client(&http);
    let suse_obs =
        crate::test_support::test_obs_client_with_base(&http, "https://api.suse.example");
    let gateway = GeectlObsGateway::from_instance_clients(
        &default_obs,
        [
            (
                "default".to_string(),
                geectl::obs::OBS_API_BASE.to_string(),
                false,
                &default_obs,
            ),
            (
                "suse".to_string(),
                "https://api.suse.example".to_string(),
                true,
                &suse_obs,
            ),
        ],
        Some(("default".to_string(), false)),
        None,
    );
    for label in ["", "default"] {
        let resolved = gateway.resolve_instance(label).unwrap();
        assert_eq!(resolved.alias, "default");
        assert!(!resolved.alias_configured, "{label:?}: {resolved:?}");
        assert!(resolved.is_default);
    }
    assert!(gateway.resolve_instance("suse").unwrap().alias_configured);
    // No view for the filing alias: the root answer still
    // preserves the synthesized flag.
    let gateway = GeectlObsGateway::from_instance_clients(
        &default_obs,
        [(
            "suse".to_string(),
            "https://api.suse.example".to_string(),
            true,
            &suse_obs,
        )],
        Some(("default".to_string(), false)),
        None,
    );
    for label in ["", "default"] {
        let resolved = gateway.resolve_instance(label).unwrap();
        assert_eq!(resolved.alias, "default");
        assert!(!resolved.alias_configured, "{label:?}: {resolved:?}");
        assert!(resolved.is_default);
    }
    // The configured spelling resolves true on the same paths.
    let gateway = GeectlObsGateway::from_instance_clients(
        &default_obs,
        [(
            "suse".to_string(),
            "https://api.suse.example".to_string(),
            true,
            &suse_obs,
        )],
        Some(("default".to_string(), true)),
        None,
    );
    assert!(gateway.resolve_instance("").unwrap().alias_configured);
    assert!(
        gateway
            .resolve_instance("default")
            .unwrap()
            .alias_configured
    );
}

#[test]
fn for_instance_refuses_an_alias_with_no_client() {
    let http = FakeHttpClient::new();
    let default_obs = crate::test_support::test_obs_client(&http);
    let mut clients = std::collections::HashMap::new();
    clients.insert(
        "default".to_string(),
        (
            geectl::obs::OBS_API_BASE.to_string(),
            crate::test_support::test_obs_client(&http),
        ),
    );
    let gateway = GeectlObsGateway::from_instance_clients(
        &default_obs,
        clients
            .iter()
            .map(|(alias, (url, client))| (alias.clone(), url.clone(), true, client)),
        Some(("default".to_string(), true)),
        None,
    );
    let err = match gateway.for_instance("missing") {
        Ok(_) => panic!("for_instance routed an alias with no client"),
        Err(err) => err,
    };
    assert_eq!(err.kind(), ErrorKind::ConfigError);
    assert!(
        err.to_string()
            .contains("no OBS client for instance \"missing\""),
        "wrong refusal: {err}"
    );
}

#[test]
fn for_instance_on_a_single_client_gateway_refuses_a_named_alias() {
    let http = FakeHttpClient::new().with(
        "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.spec",
        "default spec",
    );
    let obs = crate::test_support::test_obs_client(&http);
    let gateway = GeectlObsGateway::new(&obs);
    // One client only: an empty label routes to it, as
    // does a label naming the default alias — the single
    // client IS the default client. Any other named alias has
    // no client here, so it errors instead of silently
    // routing through the default.
    assert_eq!(
        gateway
            .for_instance("")
            .unwrap()
            .source_file("openSUSE:Factory", "foo", "foo.spec", None)
            .unwrap(),
        "default spec"
    );
    assert_eq!(
        gateway
            .for_instance("default")
            .unwrap()
            .source_file("openSUSE:Factory", "foo", "foo.spec", None)
            .unwrap(),
        "default spec"
    );
    let err = match gateway.for_instance("suse") {
        Ok(_) => panic!("for_instance routed a tagged entry through the single client"),
        Err(err) => err,
    };
    assert_eq!(err.kind(), ErrorKind::ConfigError);
    assert!(
        err.to_string()
            .contains("no OBS client for instance \"suse\""),
        "wrong refusal: {err}"
    );
}

#[test]
fn for_instance_empty_label_falls_back_to_the_default_client_without_a_default_view() {
    // A populated scan whose default alias has no view (the
    // default carries only legacy credentials): explicitly
    // default work still files through the default client,
    // while a named alias without a view refuses.
    let http = FakeHttpClient::new().with(
        "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.spec",
        "default spec",
    );
    let default_obs = crate::test_support::test_obs_client(&http);
    let mut clients = std::collections::HashMap::new();
    clients.insert(
        "suse".to_string(),
        (
            "https://api.suse.example".to_string(),
            crate::test_support::test_obs_client_with_base(&http, "https://api.suse.example"),
        ),
    );
    let gateway = GeectlObsGateway::from_instance_clients(
        &default_obs,
        clients
            .iter()
            .map(|(alias, (url, client))| (alias.clone(), url.clone(), true, client)),
        Some(("default".to_string(), true)),
        None,
    );
    assert_eq!(
        gateway
            .for_instance("")
            .unwrap()
            .source_file("openSUSE:Factory", "foo", "foo.spec", None)
            .unwrap(),
        "default spec"
    );
    // An entry explicitly tagged with the default alias takes
    // the same fallback.
    assert_eq!(
        gateway
            .for_instance("default")
            .unwrap()
            .source_file("openSUSE:Factory", "foo", "foo.spec", None)
            .unwrap(),
        "default spec"
    );
    assert!(gateway.for_instance("missing").is_err());
}

#[test]
fn acting_login_comes_from_each_instances_own_client() {
    let http = FakeHttpClient::new();
    let default_obs = SshObsClient::with_base_and_credentials(
        &http,
        "https://api.opensuse.org",
        geectl::auth::Credentials::Signature {
            username: "default-user".to_string(),
            key: geectl::auth::SignatureKey::File("id_ed25519".into()),
        },
    )
    .unwrap();
    let mut clients = std::collections::HashMap::new();
    clients.insert(
        "default".to_string(),
        (geectl::obs::OBS_API_BASE.to_string(), default_obs),
    );
    clients.insert(
        "suse".to_string(),
        (
            "https://api.suse.example".to_string(),
            SshObsClient::with_base_and_credentials(
                &http,
                "https://api.suse.example",
                geectl::auth::Credentials::Signature {
                    username: "suse-user".to_string(),
                    key: geectl::auth::SignatureKey::File("id_ed25519".into()),
                },
            )
            .unwrap(),
        ),
    );
    let gateway = GeectlObsGateway::from_instance_clients(
        &clients.get("default").unwrap().1,
        clients
            .iter()
            .map(|(alias, (url, client))| (alias.clone(), url.clone(), true, client)),
        Some(("default".to_string(), true)),
        None,
    );
    assert_eq!(
        gateway
            .for_instance("default")
            .unwrap()
            .acting_login()
            .as_deref(),
        Some("default-user")
    );
    assert_eq!(
        gateway
            .for_instance("suse")
            .unwrap()
            .acting_login()
            .as_deref(),
        Some("suse-user")
    );
    assert_eq!(
        gateway.for_instance("").unwrap().acting_login().as_deref(),
        Some("default-user")
    );
    // A Bearer-only client cannot be built at all: the
    // SSH-only policy refuses the form at construction,
    // so no view ever names a login from it.
    let bearer_err = match SshObsClient::with_base_and_credentials(
        &http,
        "https://api.opensuse.org",
        geectl::auth::Credentials::Bearer {
            token: "secret".into(),
        },
    ) {
        Ok(_) => panic!("Bearer client built"),
        Err(err) => err,
    };
    assert!(bearer_err.to_string().contains("SSH"), "{bearer_err}");
    // Signature credentials carry the username too.
    let signature_obs = SshObsClient::with_base_and_credentials(
        &http,
        "https://api.opensuse.org",
        geectl::auth::Credentials::Signature {
            username: "signature-user".to_string(),
            key: geectl::auth::SignatureKey::File("id_ed25519".into()),
        },
    )
    .unwrap();
    let signature_gateway = GeectlObsGateway::new(&signature_obs);
    assert_eq!(
        signature_gateway.acting_login().as_deref(),
        Some("signature-user")
    );
}

/// Warning-severity findings render, error-severity findings
/// do not: `file_submit` surfaces only warnings (errors refuse
/// the filing inside geectl), so the filter is the whole
/// surfacing contract.
#[test]
fn validator_warnings_keep_warnings_only() {
    use geectl::validators::Finding;
    let findings = vec![
        Finding::warning(
            "source-url-unreachable",
            "cannot reach https://example.invalid/x".to_string(),
        ),
        Finding::error("copyright-missing", "no copyright holder".to_string()),
        Finding::warning("changelog-shape", "entry lacks a detail line".to_string()),
    ];
    assert_eq!(
        validator_warnings(&findings),
        vec![
            "warning: source-url-unreachable: cannot reach https://example.invalid/x".to_string(),
            "warning: changelog-shape: entry lacks a detail line".to_string(),
        ]
    );
}

/// The shared surfacing lines render the submit path's exact
/// format — `file_forward` prints these, so a forward warning
/// reads exactly like a submit warning on the filing log, and
/// error-severity findings never render (they refuse inside
/// geectl).
#[test]
fn downgrade_waiver_wiring_reads_source_at_the_pin() {
    // The gateway wiring behind the pure decision: the
    // source specs read at the payload's pinned revision,
    // the target current; a failed read or a bad
    // pin forces nothing.
    let entry = DowngradeOverride {
        package: "foo".to_string(),
        target_project: "devel:languages:python".to_string(),
        filed_evr: "1.0-0".to_string(),
        target_evr: "2.0-0".to_string(),
        decided_by: "tom".to_string(),
        reason: "bad upstream release".to_string(),
    };
    let payload = SrPayload::new(
        "home:scarabeus_iv",
        "foo",
        "devel:languages:python",
        "foo",
        "Downgrade foo to 1.0",
        "- Downgrade to 1.0.",
        &[],
    )
    .unwrap()
    .with_source_rev("7")
    .unwrap();
    let gateway = || {
        let mut gateway = FakeObsGateway::new();
        gateway.source_file_by_key.insert(
            (
                "home:scarabeus_iv".to_string(),
                "foo".to_string(),
                "foo.spec".to_string(),
            ),
            "Name: foo\nVersion: 1.0\nRelease: 0\n".to_string(),
        );
        gateway.source_file_by_key.insert(
            (
                "devel:languages:python".to_string(),
                "foo".to_string(),
                "foo.spec".to_string(),
            ),
            "Name: foo\nVersion: 2.0\nRelease: 0\n".to_string(),
        );
        gateway
    };
    let gw = gateway();
    let waiver = downgrade_waiver_for(&gw, std::slice::from_ref(&entry), &payload, true)
        .expect("authorized downgrade waives");
    assert_eq!(waiver.len(), 1);
    assert_eq!(waiver[0].file, "foo.spec");
    assert_eq!(waiver[0].filed_evr, "1.0-0");
    assert_eq!(waiver[0].target_evr, "2.0-0");
    // Source content read at the pin, target current.
    assert_eq!(
        gw.source_file_revs.borrow().as_slice(),
        [Some("7".to_string()), None]
    );
    // No entry, wrong pair: no waiver.
    assert!(downgrade_waiver_for(&gw, &[], &payload, true).is_none());
    let mut wrong = entry.clone();
    wrong.filed_evr = "0.9-0".to_string();
    assert!(downgrade_waiver_for(&gw, std::slice::from_ref(&wrong), &payload, true).is_none());
    // Source listing at the pin fails: no waiver.
    let mut gw = gateway();
    gw.source_files_at_rev_err_by_key.insert(
        (
            "home:scarabeus_iv".to_string(),
            "foo".to_string(),
            "7".to_string(),
        ),
        GeectlError::new(ErrorKind::ServerError, "boom"),
    );
    assert!(downgrade_waiver_for(&gw, std::slice::from_ref(&entry), &payload, true).is_none());
    // Target read fails: no waiver.
    let mut gw = gateway();
    gw.source_files_err_by_key.insert(
        ("devel:languages:python".to_string(), "foo".to_string()),
        GeectlError::new(ErrorKind::ServerError, "boom"),
    );
    assert!(downgrade_waiver_for(&gw, std::slice::from_ref(&entry), &payload, true).is_none());
}

/// The downgrade waiver is scoped to the authorized
/// findings in both filing paths: an authorized
/// downgrade alone files (dry-run), the same downgrade
/// beside an unrelated blocking validator error refuses
/// with that error's rule — registry-wide force never
/// demotes it. The unrelated error is an unresolved
/// `Source:` entry; without the waiver entry the
/// downgrade itself refuses.
#[test]
fn downgrade_waiver_scopes_force_to_authorized_findings_both_paths() {
    const CHANGES_NEW: &str = "-------------------------------------------------------------------\nTue Jun  2 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Downgrade to 1.0 (boo#123456)\n\n-------------------------------------------------------------------\nWed May 27 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 2.0\n  * Fix a crash (boo#123456)\n\n-------------------------------------------------------------------\nTue May 26 10:00:00 UTC 2026 - Jane Packager <jane@example.com>\n\n- Initial package\n";
    const CHANGES_BASE: &str = "-------------------------------------------------------------------\nWed May 27 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 2.0\n  * Fix a crash (boo#123456)\n\n-------------------------------------------------------------------\nTue May 26 10:00:00 UTC 2026 - Jane Packager <jane@example.com>\n\n- Initial package\n";
    fn directory_xml(project: &str, package: &str) -> String {
        format!(
            "<directory name=\"{project}/{package}\" rev=\"1\" vrev=\"1\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"><entry name=\"{package}.spec\" md5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" size=\"100\" mtime=\"1700000000\"/><entry name=\"{package}.changes\" md5=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\" size=\"100\" mtime=\"1700000000\"/></directory>"
        )
    }
    // `unrelated` adds a Source: entry resolving to no
    // committed file: a blocking source-files error
    // beside the downgrade finding.
    let http_for = |unrelated: bool, filed_spec: &str, target_spec: &str| {
        let source_spec = if unrelated {
            format!("{filed_spec}Source0: foo-1.0.tar.gz\n%changelog\n")
        } else {
            format!("{filed_spec}%changelog\n")
        };
        let target_spec = format!("{target_spec}%changelog\n");
        FakeHttpClient::new()
            .with(
                &forward_guard_search_url(),
                "<collection matches=\"0\"></collection>",
            )
            .with(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                "<package name=\"foo\" project=\"openSUSE:Factory\"><title>foo</title><devel project=\"devel:languages:python\" package=\"foo\"/></package>",
            )
            .with(
                "https://api.opensuse.org/source/home:scarabeus_iv/foo",
                &directory_xml("home:scarabeus_iv", "foo"),
            )
            .with(
                "https://api.opensuse.org/source/home:scarabeus_iv/foo/foo.spec",
                &source_spec,
            )
            .with(
                "https://api.opensuse.org/source/home:scarabeus_iv/foo/foo.changes",
                CHANGES_NEW,
            )
            .with(
                "https://api.opensuse.org/source/devel:languages:python/foo",
                &directory_xml("devel:languages:python", "foo"),
            )
            .with(
                "https://api.opensuse.org/source/devel:languages:python/foo/foo.spec",
                &target_spec,
            )
            .with(
                "https://api.opensuse.org/source/devel:languages:python/foo/foo.changes",
                CHANGES_BASE,
            )
            .with(
                "https://api.opensuse.org/search/request?match=%28state%2F%40name%3D%27new%27%20or%20state%2F%40name%3D%27review%27%29%20and%20action%2F%40type%3D%27maintenance_incident%27%20and%20action%5Bsource%2F%40package%3D%27foo.SUSE_SLE-15-SP6_Update%27%20and%20target%2F%40project%3D%27fixture%3AMaintenance%27%5D",
                "<collection matches=\"0\"></collection>",
            )
            .with(
                "https://api.opensuse.org/search/request?match=%28state%2F%40name%3D%27new%27%20or%20state%2F%40name%3D%27review%27%29%20and%20action%2F%40type%3D%27change_devel%27%20and%20action%5Btarget%2F%40project%3D%27devel%3Alanguages%3Apython%27%20and%20target%2F%40package%3D%27foo%27%5D",
                "<collection matches=\"0\"></collection>",
            )
            .with(
                "https://api.opensuse.org/search/request?match=%28state%2F%40name%3D%27new%27%20or%20state%2F%40name%3D%27review%27%29%20and%20action%2F%40type%3D%27delete%27%20and%20action%5Btarget%2F%40project%3D%27home%3Ascarabeus_iv%27%5D",
                "<collection matches=\"0\"></collection>",
            )
            .with(
                "https://api.opensuse.org/search/package?match=devel%2F%40project%3D%27home%3Ascarabeus_iv%27%20and%20devel%2F%40package%3D%27foo%27",
                "<collection matches=\"0\"></collection>",
            )
            .with(
                "https://src.opensuse.org/api/v1/repos/openSUSE/Factory/raw/pkgs/_meta/devel_packages",
                "foo devel:languages:python\n",
            )
            .with(
                "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
                "<project name=\"home:scarabeus_iv\"><repository name=\"openSUSE_Tumbleweed\"><arch>x86_64</arch><arch>aarch64</arch></repository></project>",
            )
            .with(
                "https://api.opensuse.org/source/devel:languages:python/_meta",
                "<project name=\"devel:languages:python\"><title>Python</title></project>",
            )
            .with(
                "https://api.opensuse.org/search/request?match=action%5Bsource%2F%40project%3D%27home%3Ascarabeus_iv%27%20and%20source%2F%40package%3D%27foo%27%20and%20target%2F%40project%3D%27devel%3Alanguages%3Apython%27%20and%20target%2F%40package%3D%27foo%27%5D%20and%20%28state%2F%40name%3D%27new%27%20or%20state%2F%40name%3D%27review%27%29%20and%20action%2F%40type%3D%27submit%27",
                "<collection matches=\"0\"></collection>",
            )
            .with(
                "https://api.opensuse.org/build/home:scarabeus_iv/openSUSE_Tumbleweed/x86_64/_builddepinfo?view=revpkgnames&package=foo",
                "<builddepinfo/>",
            )
            .with(
                "https://api.opensuse.org/build/home:scarabeus_iv/openSUSE_Tumbleweed/aarch64/_builddepinfo?view=revpkgnames&package=foo",
                "<builddepinfo/>",
            )
    };
    // Version, release-only and epoch-drop downgrades
    // are all waivable: the waiver list must not filter
    // to version-lower alone.
    for (filed_spec, target_spec, filed_evr, target_evr) in [
        (
            "# Copyright (c) 2024 SUSE LLC\nName: foo\nVersion: 1.0\nRelease: 0\n",
            "# Copyright (c) 2024 SUSE LLC\nName: foo\nVersion: 2.0\nRelease: 0\n",
            "1.0-0",
            "2.0-0",
        ),
        (
            "# Copyright (c) 2024 SUSE LLC\nName: foo\nVersion: 2.0\nRelease: 0\n",
            "# Copyright (c) 2024 SUSE LLC\nName: foo\nVersion: 2.0\nRelease: 1\n",
            "2.0-0",
            "2.0-1",
        ),
        (
            "# Copyright (c) 2024 SUSE LLC\nName: foo\nVersion: 2.0\nRelease: 0\n",
            "# Copyright (c) 2024 SUSE LLC\nName: foo\nEpoch: 1\nVersion: 1.0\nRelease: 0\n",
            "2.0-0",
            "1:1.0-0",
        ),
    ] {
        let entry = DowngradeOverride {
            package: "foo".to_string(),
            target_project: "devel:languages:python".to_string(),
            filed_evr: filed_evr.to_string(),
            target_evr: target_evr.to_string(),
            decided_by: "tom".to_string(),
            reason: "bad upstream release".to_string(),
        };
        let payload = SrPayload::new(
            "home:scarabeus_iv",
            "foo",
            "devel:languages:python",
            "foo",
            "Downgrade foo to 1.0",
            "- Downgrade to 1.0.",
            &[],
        )
        .unwrap();
        for forward in [false, true] {
            let file = |unrelated: bool, waived: bool| {
                let http = http_for(unrelated, filed_spec, target_spec);
                let obs = crate::test_support::test_obs_client(&http);
                let gateway = GeectlObsGateway::new(&obs);
                let gateway = if waived {
                    gateway.with_downgrade_overrides(std::slice::from_ref(&entry))
                } else {
                    gateway
                };
                let dry = DryRun::new(true);
                if forward {
                    gateway.file_forward(&payload, &dry)
                } else {
                    gateway.file_submit(&payload, &dry)
                }
            };
            // Authorized downgrade alone: files.
            assert_eq!(
                file(false, true).unwrap(),
                None,
                "forward={forward}: authorized downgrade must file"
            );
            // No waiver entry: the downgrade refuses.
            let refused = file(false, false).unwrap_err();
            assert_eq!(
                refused.validator_refusal_rule(),
                Some("version-downgrade"),
                "forward={forward}: {refused:?}"
            );
            // Authorized downgrade beside an unrelated
            // blocking error: refuses on the unrelated
            // error, never demoted by the waiver.
            let refused = file(true, true).unwrap_err();
            assert_eq!(
                refused.validator_refusal_rule(),
                Some("source-entry-unresolved"),
                "forward={forward}: {refused:?}"
            );
            assert!(
                refused
                    .error
                    .to_string()
                    .contains("source-entry-unresolved"),
                "forward={forward} {filed_evr} vs {target_evr}: {refused:?}"
            );
            // Source moves after the unforced refusal:
            // an unrelated error arising before the
            // forced retry is caught by the bracket and
            // nothing files forced. The clean spec serves
            // the waiver reads and the first attempt; the
            // moved spec (unresolved Source:) serves from
            // the bracket attempt on.
            let clean_spec = format!("{filed_spec}%changelog\n");
            let moved_spec = format!("{filed_spec}Source0: foo-1.0.tar.gz\n%changelog\n");
            let mut bodies = vec![clean_spec.as_str(); 3];
            bodies.push(moved_spec.as_str());
            let http = http_for(false, filed_spec, target_spec).with_sequence(
                "https://api.opensuse.org/source/home:scarabeus_iv/foo/foo.spec",
                &bodies,
            );
            let obs = crate::test_support::test_obs_client(&http);
            let gateway =
                GeectlObsGateway::new(&obs).with_downgrade_overrides(std::slice::from_ref(&entry));
            let dry = DryRun::new(true);
            let refused = if forward {
                gateway.file_forward(&payload, &dry)
            } else {
                gateway.file_submit(&payload, &dry)
            }
            .unwrap_err();
            assert_eq!(
                refused.validator_refusal_rule(),
                Some("source-entry-unresolved"),
                "forward={forward}: {refused:?}"
            );
            assert!(
                refused.error.to_string().contains("bracket refused"),
                "forward={forward}: {refused:?}"
            );
        }
    }
}

/// Live waiver outcomes past the bracket: a bracket
/// attempt that passes validation with a new warning and
/// then fails ambiguously on the create POST carries no
/// refusal rule (the intent must reconcile, never clear
/// as a proven refusal), and a forced attempt carrying a
/// new unwaived finding escalates with the filed id when
/// the create returns one and as an unknown landing when
/// it fails ambiguously — one create POST either way,
/// never a repeat.
#[test]
fn downgrade_waiver_live_bracket_and_forced_outcomes() {
    const CHANGES_NEW: &str = "-------------------------------------------------------------------\nTue Jun  2 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Downgrade to 1.0 (boo#123456)\n\n-------------------------------------------------------------------\nWed May 27 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 2.0\n  * Fix a crash (boo#123456)\n\n-------------------------------------------------------------------\nTue May 26 10:00:00 UTC 2026 - Jane Packager <jane@example.com>\n\n- Initial package\n";
    const CHANGES_BASE: &str = "-------------------------------------------------------------------\nWed May 27 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 2.0\n  * Fix a crash (boo#123456)\n\n-------------------------------------------------------------------\nTue May 26 10:00:00 UTC 2026 - Jane Packager <jane@example.com>\n\n- Initial package\n";
    fn directory_xml(project: &str, package: &str) -> String {
        format!(
            "<directory name=\"{project}/{package}\" rev=\"1\" vrev=\"1\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"><entry name=\"{package}.spec\" md5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" size=\"100\" mtime=\"1700000000\"/><entry name=\"{package}.changes\" md5=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\" size=\"100\" mtime=\"1700000000\"/></directory>"
        )
    }
    let filed_spec = "# Copyright (c) 2024 SUSE LLC\nName: foo\nVersion: 1.0\nRelease: 0\n";
    let target_spec = "# Copyright (c) 2024 SUSE LLC\nName: foo\nVersion: 2.0\nRelease: 0\n";
    let http_for = |source_spec: &str, target_spec: &str| {
        FakeHttpClient::new()
            .with(
                &forward_guard_search_url(),
                "<collection matches=\"0\"></collection>",
            )
            .with(
                "https://api.opensuse.org/search/request?match=action%5Bsource%2F%40project%3D%27home%3Ascarabeus_iv%27%20and%20source%2F%40package%3D%27foo%27%20and%20target%2F%40project%3D%27devel%3Alanguages%3Apython%27%20and%20target%2F%40package%3D%27foo%27%5D%20and%20%28state%2F%40name%3D%27new%27%20or%20state%2F%40name%3D%27review%27%29%20and%20action%2F%40type%3D%27submit%27",
                "<collection matches=\"0\"></collection>",
            )
            .with(
                "https://api.opensuse.org/search/request?match=%28state%2F%40name%3D%27new%27%20or%20state%2F%40name%3D%27review%27%29%20and%20action%2F%40type%3D%27submit%27%20and%20action%5Bsource%2F%40project%3D%27home%3Ascarabeus_iv%27%20and%20source%2F%40package%3D%27foo%27%20and%20target%2F%40project%3D%27devel%3Alanguages%3Apython%27%20and%20target%2F%40package%3D%27foo%27%5D",
                "<collection matches=\"0\"></collection>",
            )
            .with(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                "<package name=\"foo\" project=\"openSUSE:Factory\"><title>foo</title><devel project=\"devel:languages:python\" package=\"foo\"/></package>",
            )
            .with(
                "https://api.opensuse.org/source/home:scarabeus_iv/foo",
                &directory_xml("home:scarabeus_iv", "foo"),
            )
            .with(
                "https://api.opensuse.org/source/home:scarabeus_iv/foo/foo.spec",
                source_spec,
            )
            .with(
                "https://api.opensuse.org/source/home:scarabeus_iv/foo/foo.changes",
                CHANGES_NEW,
            )
            .with(
                "https://api.opensuse.org/source/devel:languages:python/foo",
                &directory_xml("devel:languages:python", "foo"),
            )
            .with(
                "https://api.opensuse.org/source/devel:languages:python/foo/foo.spec",
                target_spec,
            )
            .with(
                "https://api.opensuse.org/source/devel:languages:python/foo/foo.changes",
                CHANGES_BASE,
            )
            .with(
                "https://api.opensuse.org/search/request?match=%28state%2F%40name%3D%27new%27%20or%20state%2F%40name%3D%27review%27%29%20and%20action%2F%40type%3D%27maintenance_incident%27%20and%20action%5Bsource%2F%40package%3D%27foo.SUSE_SLE-15-SP6_Update%27%20and%20target%2F%40project%3D%27fixture%3AMaintenance%27%5D",
                "<collection matches=\"0\"></collection>",
            )
            .with(
                "https://api.opensuse.org/search/request?match=%28state%2F%40name%3D%27new%27%20or%20state%2F%40name%3D%27review%27%29%20and%20action%2F%40type%3D%27change_devel%27%20and%20action%5Btarget%2F%40project%3D%27devel%3Alanguages%3Apython%27%20and%20target%2F%40package%3D%27foo%27%5D",
                "<collection matches=\"0\"></collection>",
            )
            .with(
                "https://api.opensuse.org/search/request?match=%28state%2F%40name%3D%27new%27%20or%20state%2F%40name%3D%27review%27%29%20and%20action%2F%40type%3D%27delete%27%20and%20action%5Btarget%2F%40project%3D%27home%3Ascarabeus_iv%27%5D",
                "<collection matches=\"0\"></collection>",
            )
            .with(
                "https://api.opensuse.org/search/package?match=devel%2F%40project%3D%27home%3Ascarabeus_iv%27%20and%20devel%2F%40package%3D%27foo%27",
                "<collection matches=\"0\"></collection>",
            )
            .with(
                "https://src.opensuse.org/api/v1/repos/openSUSE/Factory/raw/pkgs/_meta/devel_packages",
                "foo devel:languages:python\n",
            )
            .with(
                "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
                "<project name=\"home:scarabeus_iv\"><repository name=\"openSUSE_Tumbleweed\"><arch>x86_64</arch><arch>aarch64</arch></repository></project>",
            )
            .with(
                "https://api.opensuse.org/source/devel:languages:python/_meta",
                "<project name=\"devel:languages:python\"><title>python</title></project>",
            )
            .with(
                "https://api.opensuse.org/build/home:scarabeus_iv/openSUSE_Tumbleweed/x86_64/_builddepinfo?view=revpkgnames&package=foo",
                "<builddepinfo/>",
            )
            .with(
                "https://api.opensuse.org/build/home:scarabeus_iv/openSUSE_Tumbleweed/aarch64/_builddepinfo?view=revpkgnames&package=foo",
                "<builddepinfo/>",
            )
    };
    let entry = DowngradeOverride {
        package: "foo".to_string(),
        target_project: "devel:languages:python".to_string(),
        filed_evr: "1.0-0".to_string(),
        target_evr: "2.0-0".to_string(),
        decided_by: "tom".to_string(),
        reason: "bad upstream release".to_string(),
    };
    let payload = SrPayload::new(
        "home:scarabeus_iv",
        "foo",
        "devel:languages:python",
        "foo",
        "Downgrade foo to 1.0",
        "- Downgrade to 1.0.",
        &[],
    )
    .unwrap();
    let clean_source = format!("{filed_spec}%changelog\n");
    let clean_target = format!("{target_spec}%changelog\n");
    // Bracket passes validation with a new warning, then
    // the create POST fails ambiguously: the target moves
    // between the quiet waiver recompute and the bracket
    // validator read (downgrade gone, a copyright holder
    // the source drops), so the bracket attempt files
    // unforced and the create answer is a server error.
    let moved_target = "# Copyright (c) 2016 Ioda-Net\n# Copyright (c) 2024 SUSE LLC\nName: foo\nVersion: 1.0\nRelease: 0\n%changelog\n";
    let http = http_for(&clean_source, &clean_target)
        .with_sequence(
            "https://api.opensuse.org/source/devel:languages:python/foo/foo.spec",
            &[
                clean_target.as_str(),
                clean_target.as_str(),
                clean_target.as_str(),
                moved_target,
            ],
        )
        .with_post_status(
            "https://api.opensuse.org/request?cmd=create&addrevision=1",
            500,
            "boom",
        );
    let obs = crate::test_support::test_obs_client(&http);
    let gateway =
        GeectlObsGateway::new(&obs).with_downgrade_overrides(std::slice::from_ref(&entry));
    let refused = gateway
        .file_submit(&payload, &DryRun::new(false))
        .unwrap_err();
    assert_eq!(
        refused.validator_refusal_rule(),
        None,
        "a new warning beside an ambiguous create is no refusal: {refused:?}"
    );
    assert!(
        refused
            .error
            .to_string()
            .contains("copyright-holder-removed"),
        "{refused:?}"
    );
    assert!(
        refused.error.to_string().contains("must reconcile"),
        "{refused:?}"
    );
    assert_eq!(http.posted().len(), 1, "one create POST, never a repeat");
    // Forced attempt with a new unwaived finding: the
    // source moves between the bracket and forced reads
    // (an unresolved Source: the force demotes). A
    // returned id records with the revoke escalation; an
    // ambiguous create escalates as an unknown landing.
    let moved_source = format!("{filed_spec}Source0: foo-1.0.tar.gz\n%changelog\n");
    for (status, body) in [
        (
            200,
            "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>",
        ),
        (500, "boom"),
    ] {
        let http = http_for(&clean_source, &clean_target)
            .with_sequence(
                "https://api.opensuse.org/source/home:scarabeus_iv/foo/foo.spec",
                &[
                    clean_source.as_str(),
                    clean_source.as_str(),
                    clean_source.as_str(),
                    clean_source.as_str(),
                    moved_source.as_str(),
                ],
            )
            .with_post_status(
                "https://api.opensuse.org/request?cmd=create&addrevision=1",
                status,
                body,
            );
        let obs = crate::test_support::test_obs_client(&http);
        let gateway =
            GeectlObsGateway::new(&obs).with_downgrade_overrides(std::slice::from_ref(&entry));
        let refused = gateway
            .file_submit(&payload, &DryRun::new(false))
            .unwrap_err();
        assert!(
            refused
                .error
                .to_string()
                .contains("source-entry-unresolved"),
            "status {status}: {refused:?}"
        );
        assert!(
            refused.error.to_string().contains("revoke"),
            "status {status}: {refused:?}"
        );
        assert_eq!(refused.validator_refusal_rule(), None, "status {status}");
        if status == 200 {
            assert_eq!(refused.filed_id(), Some("1400001"), "{refused:?}");
            assert!(!refused.filed_unwaived_unknown_landing());
        } else {
            assert_eq!(refused.filed_id(), None, "{refused:?}");
            assert!(refused.filed_unwaived_unknown_landing(), "{refused:?}");
        }
        assert_eq!(http.posted().len(), 1, "status {status}: one create POST");
    }
}

/// The shared ambiguous-POST classification: every kind
/// that can surface after the create may have landed is
/// ambiguous, proven refusals are not. This is the one
/// list both the gateway's forced-unwaived mapping and
/// the submitter's intent retention read.
#[test]
fn ambiguous_filing_error_kind_pins_the_shared_list() {
    for kind in [
        ErrorKind::NetworkError,
        ErrorKind::Timeout,
        ErrorKind::ServerError,
        ErrorKind::Redirect,
        ErrorKind::InternalError,
        ErrorKind::TlsError,
        ErrorKind::ContentTooLarge,
        ErrorKind::UndecodableContent,
        ErrorKind::UnsupportedContentEncoding,
        ErrorKind::ResultLimitExceeded,
        ErrorKind::SearchTooBroad,
        ErrorKind::FiledUncheckedHead,
    ] {
        assert!(
            ambiguous_filing_error_kind(kind),
            "{kind:?} must be ambiguous"
        );
        assert!(ambiguous_filing_error(&GeectlError::new(
            kind,
            "post failed"
        )));
    }
    for kind in [
        ErrorKind::InvalidInput,
        ErrorKind::AuthFailed,
        ErrorKind::AlreadyExists,
        ErrorKind::FiledForeignDuplicate,
        ErrorKind::RateLimited,
        ErrorKind::NotFound,
        ErrorKind::ValidationFailed,
        ErrorKind::ConfigError,
        ErrorKind::MissingCredentials,
        ErrorKind::CredentialsNotForwarded,
        ErrorKind::UnsupportedFlagForBackend,
    ] {
        assert!(
            !ambiguous_filing_error_kind(kind),
            "{kind:?} must be a refusal"
        );
        assert!(!ambiguous_filing_error(&GeectlError::new(
            kind,
            "post refused"
        )));
    }
}

/// The forced-error mapping preserves the unwaived reason
/// through a filed-foreign-duplicate landing, and only an
/// actual validator refusal carries a refusal rule.
#[test]
fn forced_unwaived_error_preserves_reason_by_kind() {
    use geectl::validators::Finding;
    let unwaived = Finding::warning(
        "source-entry-unresolved",
        "Source0 resolves to no committed file".to_string(),
    );
    let forced = vec![unwaived.clone()];
    let unwaived_refs: Vec<&Finding> = forced.iter().collect();
    let foreign = forced_unwaived_error(
        GeectlError::new(
            ErrorKind::FiledForeignDuplicate,
            "filed submit request 1005: duplicates foreign open submit request 1003",
        ),
        &unwaived_refs,
        &forced,
        true,
    );
    assert_eq!(foreign.error.kind(), ErrorKind::FiledForeignDuplicate);
    let reason = foreign
        .unwaived_foreign_duplicate_reason()
        .expect("unwaived reason rides the foreign duplicate");
    assert!(reason.contains("source-entry-unresolved"), "{reason}");
    assert!(reason.contains("revoke"), "{reason}");
    assert!(foreign.error.to_string().contains("revoke"), "{foreign:?}");
    assert_eq!(foreign.validator_refusal_rule(), None);
    // A timed-out forced create is an unknown landing,
    // never a refusal.
    let timed_out = forced_unwaived_error(
        GeectlError::new(ErrorKind::Timeout, "create timed out"),
        &unwaived_refs,
        &forced,
        true,
    );
    assert!(timed_out.filed_unwaived_unknown_landing());
    assert_eq!(timed_out.validator_refusal_rule(), None);
    // An actual validator refusal keeps its rule, keyed
    // on the error finding.
    let error_finding = Finding::error(
        "source-entry-unresolved",
        "Source0 resolves to no committed file".to_string(),
    );
    let forced = vec![error_finding];
    let unwaived_refs: Vec<&Finding> = forced.iter().collect();
    let refused = forced_unwaived_error(
        GeectlError::new(ErrorKind::InvalidInput, "validator refused"),
        &unwaived_refs,
        &forced,
        true,
    );
    assert_eq!(
        refused.validator_refusal_rule(),
        Some("source-entry-unresolved")
    );
    // A non-refusal error carrying findings carries no
    // rule at all.
    assert_eq!(
        filing_refusal_rule_for(
            &GeectlError::new(ErrorKind::Timeout, "create timed out"),
            &forced
        ),
        None
    );
}

/// The waiver matcher names only the authorized
/// downgrade's own findings: the same rules' other
/// errors, and a downgrade finding for another EVR
/// pair, never match.
#[test]
fn authorized_downgrade_finding_matches_only_the_authorized_pair() {
    use geectl::validators::Finding;
    let specs = vec![crate::downgrade_policy::DowngradeSpec {
        file: "foo.spec".to_string(),
        filed_evr: "1.0-0".to_string(),
        target_evr: "2.0-0".to_string(),
    }];
    for (rule, message, expected) in [
        (
            "version-downgrade",
            "foo.spec: filed EVR 1.0-0 is older than 2.0-0 in the target \u{2014} a downgrade",
            true,
        ),
        (
            "version-downgrade",
            "foo.spec: filed EVR 0:1.0-0 is older than 0:2.0-0 in the target \u{2014} a downgrade",
            true,
        ),
        (
            "version-downgrade",
            "foo.spec: filed EVR 0.9-0 is older than 2.0-0 in the target \u{2014} a downgrade",
            false,
        ),
        (
            "version-downgrade",
            "foo.spec: cannot compare versions: the filed Version \"%{version}\" contains a macro, so no ordering exists",
            false,
        ),
        (
            "upstream-releases",
            "1.0 here is older than 2.0 in the target: a downgrade, or a checkout the target has moved past",
            true,
        ),
        (
            "upstream-releases",
            "1.0 here is older than 3.0 in the target: a downgrade, or a checkout the target has moved past",
            false,
        ),
        ("source-url-mechanism", "download failed", false),
    ] {
        let finding = Finding::error(rule, message.to_string());
        assert_eq!(
            authorized_downgrade_finding(&finding, &specs),
            expected,
            "{rule}: {message}"
        );
        assert_eq!(
            refusal_is_only_authorized_downgrade(std::slice::from_ref(&finding), &specs),
            expected,
            "{rule}: {message}"
        );
    }
    // No error at all is not a waivable refusal, and a
    // warning beside the authorized error does not
    // block the waiver.
    assert!(!refusal_is_only_authorized_downgrade(&[], &specs));
    assert!(refusal_is_only_authorized_downgrade(
        &[
            Finding::warning("copyright-holder-removed", "holder dropped".to_string()),
            Finding::error(
                "version-downgrade",
                "foo.spec: filed EVR 1.0-0 is older than 2.0-0 in the target \u{2014} a downgrade"
                    .to_string(),
            ),
        ],
        &specs
    ));
}

/// A forced attempt's new findings are unwaived unless
/// they are the authorized downgrade's own or were
/// already present in the unforced refusal: an
/// unrelated error arising between refusal and retry
/// is named, never silently demoted.
#[test]
fn unwaived_forced_findings_names_only_new_unrelated() {
    use geectl::validators::Finding;
    let specs = vec![crate::downgrade_policy::DowngradeSpec {
        file: "foo.spec".to_string(),
        filed_evr: "1.0-0".to_string(),
        target_evr: "2.0-0".to_string(),
    }];
    let downgrade = Finding::error(
        "version-downgrade",
        "foo.spec: filed EVR 1.0-0 is older than 2.0-0 in the target \u{2014} a downgrade"
            .to_string(),
    );
    let seen_warning = Finding::warning("copyright-holder-removed", "holder dropped".to_string());
    let first = vec![downgrade.clone(), seen_warning.clone()];
    // Force demotes severity; identity is rule+message.
    let mut demoted = downgrade.clone();
    demoted.severity = geectl::validators::Severity::Warning;
    let forced = vec![demoted, seen_warning];
    assert!(unwaived_forced_findings(&first, &forced, &specs).is_empty());
    let unrelated = Finding::warning(
        "source-entry-unresolved",
        "Source0 resolves to no committed file".to_string(),
    );
    let forced = vec![unrelated];
    let unwaived = unwaived_forced_findings(&first, &forced, &specs);
    assert_eq!(unwaived.len(), 1);
    assert_eq!(unwaived[0].rule, "source-entry-unresolved");
}

#[test]
fn filing_warning_lines_render_like_file_submit() {
    use geectl::validators::Finding;
    let payload = SrPayload::new(
        "home:scarabeus_iv",
        "foo",
        "devel:languages:python",
        "foo",
        "Update foo to 2.0",
        "- Update to version 2.0.",
        &[],
    )
    .unwrap();
    let findings = vec![
        Finding::warning(
            "source-url-unreachable",
            "cannot reach https://example.invalid/x".to_string(),
        ),
        Finding::error("copyright-missing", "no copyright holder".to_string()),
    ];
    assert_eq!(
        filing_warning_lines(&payload, &findings),
        vec![
            "validator warning filing home:scarabeus_iv:foo -> devel:languages:python: warning: source-url-unreachable: cannot reach https://example.invalid/x"
                .to_string(),
        ]
    );
}

/// The source and target files for the forward-warning
/// fixtures: the source spec drops the Ioda-Net holder the
/// target spec carries, so the registry records one warning
/// (`copyright-holder-removed`) on the filing — the same shape
/// as geectl's own `validator_http` fixture, re-homed to the
/// forward hop (home:scarabeus_iv/foo ->
/// devel:languages:python/foo). The changes files are
/// well-formed on both sides, so the changelog validator stays
/// quiet and the warning is the filing's only finding.
fn forward_warning_http() -> FakeHttpClient {
    const CHANGES_NEW: &str = "-------------------------------------------------------------------\nTue Jun  2 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Fix a crash (boo#123456)\n\n-------------------------------------------------------------------\nWed May 27 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 2.0\n  * Fix a crash (boo#123456)\n\n-------------------------------------------------------------------\nTue May 26 10:00:00 UTC 2026 - Jane Packager <jane@example.com>\n\n- Initial package\n";
    const CHANGES_BASE: &str = "-------------------------------------------------------------------\nWed May 27 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 2.0\n  * Fix a crash (boo#123456)\n\n-------------------------------------------------------------------\nTue May 26 10:00:00 UTC 2026 - Jane Packager <jane@example.com>\n\n- Initial package\n";
    const SOURCE_SPEC: &str =
        "# Copyright (c) 2024 SUSE LLC\nName: foo\nVersion: 2.0\nRelease: 0\n%changelog\n";
    const TARGET_SPEC: &str = "# Copyright (c) 2016 Ioda-Net S\u{00e0}rl \u{2026} Bruno Friedmann\n# Copyright (c) 2024 SUSE LLC\nName: foo\nVersion: 2.0\nRelease: 0\n%changelog\n";
    fn directory_xml(project: &str, package: &str) -> String {
        format!(
            "<directory name=\"{project}/{package}\" rev=\"1\" vrev=\"1\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"><entry name=\"{package}.spec\" md5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" size=\"100\" mtime=\"1700000000\"/><entry name=\"{package}.changes\" md5=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\" size=\"100\" mtime=\"1700000000\"/></directory>"
        )
    }
    FakeHttpClient::new()
        .with(
            &forward_guard_search_url(),
            "<collection matches=\"0\"></collection>",
        )
        .with(
            "https://api.opensuse.org/source/home:scarabeus_iv/foo",
            &directory_xml("home:scarabeus_iv", "foo"),
        )
        .with(
            "https://api.opensuse.org/source/home:scarabeus_iv/foo/foo.spec",
            SOURCE_SPEC,
        )
        .with(
            "https://api.opensuse.org/source/home:scarabeus_iv/foo/foo.changes",
            CHANGES_NEW,
        )
        .with(
            "https://api.opensuse.org/source/devel:languages:python/foo",
            &directory_xml("devel:languages:python", "foo"),
        )
        .with(
            "https://api.opensuse.org/source/devel:languages:python/foo/foo.spec",
            TARGET_SPEC,
        )
        .with(
            "https://api.opensuse.org/source/devel:languages:python/foo/foo.changes",
            CHANGES_BASE,
        )
}

/// The request-search URL the forward guard reads: the same
/// `RequestSearch` the guard builds, rendered through geectl's
/// own `UrlBuilder`, so the stub matches the read byte for
/// byte instead of hand-encoding the match expression.
fn forward_guard_search_url() -> String {
    let search = geectl::obs::RequestSearch::new()
        .source_projects(vec!["home:scarabeus_iv".to_string()])
        .source_packages(vec!["foo".to_string()])
        .target_projects(vec!["devel:languages:python".to_string()])
        .target_packages(vec!["foo".to_string()])
        .types(vec!["submit".to_string()])
        .states(geectl::obs::RequestState::OPEN_STATES.to_vec());
    geectl::url::UrlBuilder::new("https://api.opensuse.org")
        .unwrap()
        .segment("search")
        .segment("request")
        .query("match", &search.match_expr().unwrap())
        .build()
}

/// A forward filing whose report carries a real warning
/// renders exactly the filing-log line the forward path
/// prints: the source drops the Ioda-Net holder the target
/// carries, so the registry records `copyright-holder-removed`
/// on the filing and the shared helper renders it. This is
/// the pin the credential-less dry-run smoke test cannot
/// carry — without credentials the validator check is skipped
/// and the surfacing loop iterates zero findings, so it proves
/// the loop runs over a non-empty report here. The `eprintln!`
/// statement itself is the one thing tests cannot observe; the
/// loop, the report, and the line are all pinned here.
#[test]
fn forward_filing_warning_renders_as_filing_log_line() {
    use geectl::auth::Credentials;
    let http = forward_warning_http();
    let obs = SshObsClient::with_credentials(
        &http,
        Credentials::Signature {
            username: "bob".to_string(),
            key: geectl::auth::SignatureKey::File("id_ed25519".into()),
        },
    )
    .unwrap();
    let geectl_dry = geectl::obs::DryRun::new(true);
    let filing = SrFiling::new(
        obs.as_obs(),
        &geectl_dry,
        geectl::validators::ValidatorRegistry::new(),
    );
    let payload = SrPayload::new(
        "home:scarabeus_iv",
        "foo",
        "devel:languages:python",
        "foo",
        "Update foo to 2.0",
        "- Update to version 2.0.",
        &[],
    )
    .unwrap();
    assert_eq!(filing.file_forward(&payload).unwrap(), None);
    assert_eq!(
        filing_warning_lines(&payload, &filing.validator_findings()),
        vec![
            "validator warning filing home:scarabeus_iv:foo -> devel:languages:python: warning: copyright-holder-removed: foo.spec: base copyright holder \"# Copyright (c) 2016 Ioda-Net S\u{00e0}rl \u{2026} Bruno Friedmann\" has no line in the new spec"
                .to_string(),
        ]
    );
}

#[test]
fn surface_filing_warnings_reads_the_filing_on_ok_and_nothing_on_err() {
    // The one surfacing rule: on an Ok filing the helper
    // returns (and prints) the filing's warning lines; on an
    // Err filing it returns nothing and does not panic. The
    // returned lines pin the helper's Ok/Err split — the test
    // fails if the guard is inverted or the helper body is
    // emptied — and the exact line rendering is pinned by the
    // test above.
    use geectl::auth::Credentials;
    let http = forward_warning_http();
    let obs = SshObsClient::with_credentials(
        &http,
        Credentials::Signature {
            username: "bob".to_string(),
            key: geectl::auth::SignatureKey::File("id_ed25519".into()),
        },
    )
    .unwrap();
    let geectl_dry = geectl::obs::DryRun::new(true);
    let filing = SrFiling::new(
        obs.as_obs(),
        &geectl_dry,
        geectl::validators::ValidatorRegistry::new(),
    );
    let payload = SrPayload::new(
        "home:scarabeus_iv",
        "foo",
        "devel:languages:python",
        "foo",
        "Update foo to 2.0",
        "- Update to version 2.0.",
        &[],
    )
    .unwrap();
    let result = filing.file_forward(&payload);
    assert!(result.is_ok());
    assert_eq!(
        surface_filing_warnings(&filing.validator_findings(), &payload, &result),
        vec![
            "validator warning filing home:scarabeus_iv:foo -> devel:languages:python: warning: copyright-holder-removed: foo.spec: base copyright holder \"# Copyright (c) 2016 Ioda-Net S\u{00e0}rl \u{2026} Bruno Friedmann\" has no line in the new spec"
                .to_string(),
        ]
    );
    let err: Result<Option<FiledRequest>, GeectlError> =
        Err(GeectlError::new(geectl::error::ErrorKind::NotFound, "gone"));
    assert_eq!(
        surface_filing_warnings(&filing.validator_findings(), &payload, &err),
        Vec::<String>::new()
    );
}

/// The production forward path runs the registry over real
/// files: the same holder-drop fixture filed through the
/// gateway in dry-run files nothing, lands the warning render
/// and the supersede note in the plan. This pins the forward
/// path's report carries the warning — the surfacing loop's
/// real input; the exact filing-log line is pinned by the test
/// above.
#[test]
fn dry_run_forward_filing_reports_warning_in_plan() {
    use geectl::auth::Credentials;
    let http = forward_warning_http();
    let obs = SshObsClient::with_credentials(
        &http,
        Credentials::Signature {
            username: "bob".to_string(),
            key: geectl::auth::SignatureKey::File("id_ed25519".into()),
        },
    )
    .unwrap();
    let gateway = GeectlObsGateway::new(&obs);
    let dry = DryRun::new(true);

    let payload = SrPayload::new(
        "home:scarabeus_iv",
        "foo",
        "devel:languages:python",
        "foo",
        "Update foo to 2.0",
        "- Update to version 2.0.",
        &[],
    )
    .unwrap();
    assert_eq!(gateway.file_forward(&payload, &dry).unwrap(), None);
    assert!(
        dry.plan()
            .iter()
            .any(|l| l.contains("copyright-holder-removed") && l.contains("Ioda-Net")),
        "forward warning missing from plan: {:?}",
        dry.plan()
    );
    assert!(
        dry.plan().iter().any(|l| l.contains(
            "supersede the open forward from home:scarabeus_iv/foo to devel:languages:python/foo"
        )),
        "forward supersede note missing from plan: {:?}",
        dry.plan()
    );
}

/// The gateway merges geectl's dry-run filing lines into
/// freshcrab's plan: filing in dry-run returns None and the
/// would-file lines land in `DryRun::plan()`. Deleting the merge
/// in `file_submit` / `file_maintenance_update` must fail this.
/// The client carries credentials in geectl 0.4.0, so the
/// Factory-record check before the dry-run guard reads the
/// Factory meta; the fake carries the record naming the
/// target as the recorded devel, and the filing proceeds.
#[test]
fn dry_run_filing_lines_reach_freshcrab_plan() {
    let http = FakeHttpClient::new()
        .with(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
            "<package name=\"foo\" project=\"openSUSE:Factory\"><title>foo</title><devel project=\"devel:languages:python\" package=\"foo\"/></package>",
        )
        .with(
            "https://api.opensuse.org/source/home:scarabeus_iv/foo",
            "<directory></directory>",
        )
        .with(
            "https://api.opensuse.org/search/request?match=%28state%2F%40name%3D%27new%27%20or%20state%2F%40name%3D%27review%27%29%20and%20action%2F%40type%3D%27maintenance_incident%27%20and%20action%5Bsource%2F%40package%3D%27foo.SUSE_SLE-15-SP6_Update%27%20and%20target%2F%40project%3D%27fixture%3AMaintenance%27%5D",
            "<collection matches=\"0\"></collection>",
        )
        .with(
            "https://api.opensuse.org/search/request?match=%28state%2F%40name%3D%27new%27%20or%20state%2F%40name%3D%27review%27%29%20and%20action%2F%40type%3D%27change_devel%27%20and%20action%5Btarget%2F%40project%3D%27devel%3Alanguages%3Apython%27%20and%20target%2F%40package%3D%27foo%27%5D",
            "<collection matches=\"0\"></collection>",
        )
        .with(
            "https://api.opensuse.org/search/request?match=%28state%2F%40name%3D%27new%27%20or%20state%2F%40name%3D%27review%27%29%20and%20action%2F%40type%3D%27delete%27%20and%20action%5Btarget%2F%40project%3D%27home%3Ascarabeus_iv%27%5D",
            "<collection matches=\"0\"></collection>",
        )
        .with(
            "https://api.opensuse.org/search/package?match=devel%2F%40project%3D%27home%3Ascarabeus_iv%27%20and%20devel%2F%40package%3D%27foo%27",
            "<collection matches=\"0\"></collection>",
        )
        .with(
            "https://src.opensuse.org/api/v1/repos/openSUSE/Factory/raw/pkgs/_meta/devel_packages",
            "foo devel:languages:python\n",
        )
        // The delete-rdeps judge reads the target meta and
        // every repository cell on a judged arch: clear on
        // both.
        .with(
            "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
            "<project name=\"home:scarabeus_iv\"><repository name=\"openSUSE_Tumbleweed\"><arch>x86_64</arch><arch>aarch64</arch></repository></project>",
        )
        .with(
            "https://api.opensuse.org/build/home:scarabeus_iv/openSUSE_Tumbleweed/x86_64/_builddepinfo?view=revpkgnames&package=foo",
            "<builddepinfo/>",
        )
        .with(
            "https://api.opensuse.org/build/home:scarabeus_iv/openSUSE_Tumbleweed/aarch64/_builddepinfo?view=revpkgnames&package=foo",
            "<builddepinfo/>",
        );
    let obs = crate::test_support::test_obs_client(&http);
    let gateway = GeectlObsGateway::new(&obs);
    let dry = DryRun::new(true);

    let payload = SrPayload::new(
        "home:scarabeus_iv",
        "foo",
        "devel:languages:python",
        "foo",
        "Update foo to 2.0",
        "- Update to version 2.0.",
        &[],
    )
    .unwrap();
    assert_eq!(gateway.file_submit(&payload, &dry).unwrap(), None);
    assert!(
        dry.plan()
            .iter()
            .any(|l| l.contains("file submit request for foo")),
        "submit filing line missing from plan: {:?}",
        dry.plan()
    );

    // The maintenance target here is a fixture input: the
    // payload builder takes a proven target explicitly and
    // production escalates while none is proven.
    let incident = MaintenanceIncidentPayload::new(
        "home:scarabeus_iv",
        &["foo.SUSE_SLE-15-SP6_Update"],
        "fixture:Maintenance",
        "Backport the fix for foo",
    )
    .unwrap();
    assert_eq!(
        gateway
            .file_maintenance_update(&MaintenanceTarget::Obs(incident), &dry)
            .unwrap(),
        None
    );
    assert!(
        dry.plan()
            .iter()
            .any(|l| l.contains("maintenance incident")),
        "incident filing line missing from plan: {:?}",
        dry.plan()
    );

    // The maintenance branch step: in dry-run nothing is
    // branched and the would-branch line lands in the plan.
    assert_eq!(
        gateway
            .maintenance_branch("foo", &MaintenanceBranchOptions::new(), &dry)
            .unwrap(),
        None
    );
    assert!(
        dry.plan()
            .iter()
            .any(|l| l.contains("branch maintained package foo")),
        "maintenance branch line missing from plan: {:?}",
        dry.plan()
    );

    // A target project override names the landing project in
    // the would-branch line: the executor passes the plan's
    // branch project this way.
    let targeted = MaintenanceBranchOptions::new()
        .with_target_project("home:scarabeus_iv:branches:OBS_Maintained:foo")
        .unwrap();
    assert_eq!(
        gateway.maintenance_branch("foo", &targeted, &dry).unwrap(),
        None
    );
    assert!(
        dry.plan().iter().any(|l| l.contains(
            "branch maintained package foo to home:scarabeus_iv:branches:OBS_Maintained:foo"
        )),
        "targeted maintenance branch line missing from plan: {:?}",
        dry.plan()
    );

    // Change-devel and delete go through SrFiling like the
    // submit path: in dry-run they file nothing and the
    // would-file lines land in the plan.
    let change_devel = ChangeDevelPayload::new(
        "home:scarabeus_iv",
        "foo",
        "devel:languages:python",
        "foo",
        "Move the devel project for foo",
    )
    .unwrap();
    assert_eq!(
        gateway.file_change_devel(&change_devel, &dry).unwrap(),
        None
    );
    assert!(
        dry.plan()
            .iter()
            .any(|l| l.contains("file change devel request for")),
        "change-devel filing line missing from plan: {:?}",
        dry.plan()
    );

    let delete = DeletePayload::new(
        "home:scarabeus_iv",
        geectl::obs::DeleteTarget::Package("foo".to_string()),
        "Delete foo",
    )
    .unwrap();
    assert_eq!(gateway.file_delete_request(&delete, &dry).unwrap(), None);
    assert!(
        dry.plan()
            .iter()
            .any(|l| l.contains("file delete request for")),
        "delete filing line missing from plan: {:?}",
        dry.plan()
    );
}

#[test]
fn file_delete_request_refuses_dependent_and_unjudged_targets() {
    // A dependent on aarch64 alone refuses the package
    // delete; a whole-project delete names no package the
    // judge can clear and refuses UNJUDGED.
    let http = FakeHttpClient::new()
        .with(
            "https://api.opensuse.org/source/openSUSE:Factory/_meta",
            "<project name=\"openSUSE:Factory\"><repository name=\"standard\"><arch>x86_64</arch><arch>aarch64</arch></repository></project>",
        )
        .with(
            "https://api.opensuse.org/build/openSUSE:Factory/standard/x86_64/_builddepinfo?view=revpkgnames&package=foo",
            "<builddepinfo/>",
        )
        .with(
            "https://api.opensuse.org/build/openSUSE:Factory/standard/aarch64/_builddepinfo?view=revpkgnames&package=foo",
            "<builddepinfo><package name=\"bar\"><pkgdep>foo</pkgdep></package></builddepinfo>",
        );
    let obs = crate::test_support::test_obs_client(&http);
    let gateway = GeectlObsGateway::new(&obs);
    let dry = DryRun::new(true);
    let delete = DeletePayload::new(
        "openSUSE:Factory",
        geectl::obs::DeleteTarget::Package("foo".to_string()),
        "Delete foo",
    )
    .unwrap();
    let err = gateway
        .file_delete_request(&delete, &dry)
        .expect_err("a dependent must refuse the delete");
    assert!(err.to_string().contains("bar (standard/aarch64)"), "{err}");
    assert_eq!(err.kind(), ErrorKind::ValidationFailed);
    let repository = DeletePayload::new(
        "openSUSE:Factory",
        geectl::obs::DeleteTarget::Repository("standard".to_string()),
        "Delete the repository",
    )
    .unwrap();
    let err = gateway
        .file_delete_request(&repository, &dry)
        .expect_err("an unjudged repository delete must refuse");
    assert!(err.to_string().contains("unjudged"), "{err}");
    assert_eq!(err.kind(), ErrorKind::InvalidInput);
    let whole = DeletePayload::new(
        "openSUSE:Factory",
        geectl::obs::DeleteTarget::WholeProject,
        "Delete the project",
    )
    .unwrap();
    let err = gateway
        .file_delete_request(&whole, &dry)
        .expect_err("an unjudged delete must refuse");
    assert!(err.to_string().contains("unjudged"), "{err}");
    assert_eq!(err.kind(), ErrorKind::InvalidInput);
}

#[test]
fn file_delete_request_unknown_rdeps_refuses_without_filing() {
    // The aarch64 cell has no canned read: evidence is
    // unavailable, not a proven dependent. The gateway
    // refuses, names the unread cell, distinguishes the
    // unavailable evidence by kind, and files nothing.
    let http = FakeHttpClient::new()
        .with(
            "https://api.opensuse.org/source/openSUSE:Factory/_meta",
            "<project name=\"openSUSE:Factory\"><repository name=\"standard\"><arch>x86_64</arch><arch>aarch64</arch></repository></project>",
        )
        .with(
            "https://api.opensuse.org/build/openSUSE:Factory/standard/x86_64/_builddepinfo?view=revpkgnames&package=foo",
            "<builddepinfo/>",
        );
    let obs = crate::test_support::test_obs_client(&http);
    let gateway = GeectlObsGateway::new(&obs);
    let dry = DryRun::new(true);
    let delete = DeletePayload::new(
        "openSUSE:Factory",
        geectl::obs::DeleteTarget::Package("foo".to_string()),
        "Delete foo",
    )
    .unwrap();
    let err = gateway
        .file_delete_request(&delete, &dry)
        .expect_err("unread rdeps evidence must refuse the delete");
    assert_eq!(err.kind(), ErrorKind::ServerError);
    assert!(err.to_string().contains("standard/aarch64"), "{err}");
    assert!(
        !dry.plan().iter().any(|l| l.contains("file delete request")),
        "unknown evidence added a filing to the plan: {:?}",
        dry.plan()
    );
}

/// A Gitea maintenance target with no Gitea client wired fails
/// closed locally with the missing-arm refusal: the trait doc
/// promises the Gitea arm fails closed without one, and the
/// refusal must match the shared `is_missing_gitea_arm`
/// predicate (geectl fails closed itself, but with a different
/// message the worker fail-closed branches would not
/// recognise).
#[test]
fn file_maintenance_update_gitea_target_without_client_fails_closed() {
    let http = FakeHttpClient::new();
    let obs = crate::test_support::test_obs_client(&http);
    let gateway = GeectlObsGateway::new(&obs);
    let dry = DryRun::new(true);
    let options =
        PrCreateOptions::new("scarabeus_iv:foo-leap-16.0", "slfo-1.2", "Backport foo").unwrap();
    let target = MaintenanceTarget::Gitea {
        owner: "pool".to_string(),
        repo: "foo".to_string(),
        options,
    };
    let err = gateway
        .file_maintenance_update(&target, &dry)
        .expect_err("Gitea target without a client must fail");
    assert_eq!(err.kind(), ErrorKind::ConfigError);
    assert!(
        err.to_string()
            .contains("no Gitea client configured for maintenance"),
        "expected missing-arm refusal, got {err}"
    );
}

/// A 404 on the workflow file is a missing file only when the
/// repo exists: the verification read proves it, and the
/// reviewers read empty. A 404 on the repo too is an error,
/// never an empty set — a missing or private repo must not
/// fall back to the OBS role.
#[test]
fn workflow_reviewers_404_with_existing_repo_reads_empty() {
    let http = FakeHttpClient::new()
        .with_status(
            "https://src.opensuse.org/api/v1/repos/pool/foo/raw/workflow.config",
            404,
            "404 page not found",
        )
        .with(
            "https://src.opensuse.org/api/v1/repos/pool/foo",
            r#"{"owner": {"login": "pool"}, "name": "foo", "full_name": "pool/foo", "default_branch": "factory", "private": false, "clone_url": "https://src.opensuse.org/pool/foo.git", "ssh_url": "gitea@src.opensuse.org:pool/foo.git"}"#,
        );
    let obs = crate::test_support::test_obs_client(&http);
    let gitea = GiteaClient::with_base(
        &http,
        "https://src.opensuse.org",
        geectl::auth::Credentials::Bearer {
            token: "test-token".into(),
        },
    )
    .expect("gitea client");
    let gateway = GeectlObsGateway::new(&obs).with_gitea(&gitea);
    assert_eq!(
        gateway.workflow_reviewers("pool", "foo").unwrap(),
        Vec::<String>::new()
    );
}

#[test]
fn workflow_reviewers_404_with_missing_repo_errors() {
    let http = FakeHttpClient::new()
        .with_status(
            "https://src.opensuse.org/api/v1/repos/pool/foo/raw/workflow.config",
            404,
            "404 page not found",
        )
        .with_status(
            "https://src.opensuse.org/api/v1/repos/pool/foo",
            404,
            "404 page not found",
        );
    let obs = crate::test_support::test_obs_client(&http);
    let gitea = GiteaClient::with_base(
        &http,
        "https://src.opensuse.org",
        geectl::auth::Credentials::Bearer {
            token: "test-token".into(),
        },
    )
    .expect("gitea client");
    let gateway = GeectlObsGateway::new(&obs).with_gitea(&gitea);
    let err = gateway
        .workflow_reviewers("pool", "foo")
        .expect_err("a missing repo must fail, never read empty");
    assert_eq!(err.kind(), ErrorKind::NotFound);
}

/// The colon-path scmsync leg, end to end through the real
/// gateway: a colon project name (`devel:foo`) is the Gitea
/// owner, and the `maintainership` read issues the HTTP call
/// with the colon verbatim in the URL. The fake answers only
/// the exact literal-colon URL, so a mangled owner fails here.
#[test]
fn scmsync_colon_owner_maintainership_issues_literal_colon_url() {
    let http = FakeHttpClient::new().with(
        "https://src.opensuse.org/api/v1/repos/devel:foo/foo/raw/_maintainership.json",
        r#"{
            "header": {"document": "obs-maintainers", "version": "1.0"},
            "project": {"users": ["project_owner1", "project_owner2"], "groups": ["project-maintainer-group"]},
            "packages": {
                "package1": {"users": ["alice", "bob"], "groups": ["pkg1-maintainers"]},
                "package2": {"users": ["charlie"], "groups": ["pkg2-maintainers"]}
            }
        }"#,
    );
    let obs = crate::test_support::test_obs_client(&http);
    let gitea = GiteaClient::with_base(
        &http,
        "https://src.opensuse.org",
        geectl::auth::Credentials::Bearer {
            token: "test-token".into(),
        },
    )
    .expect("gitea client");
    let gateway = GeectlObsGateway::new(&obs).with_gitea(&gitea);
    let maintainership = gateway
        .maintainership("devel:foo", "foo")
        .expect("colon owner must reach the server, not fail validation");
    assert_eq!(
        maintainership.project_maintainers(),
        vec![
            "project_owner1",
            "project_owner2",
            "@project-maintainer-group"
        ]
    );
    assert_eq!(
        maintainership.package_maintainers("package1").unwrap(),
        vec!["alice", "bob", "@pkg1-maintainers"]
    );
    assert!(
        http.bearer_gets()
            .iter()
            .any(|i| i
                == "https://src.opensuse.org/api/v1/repos/devel:foo/foo/raw/_maintainership.json"),
        "expected a GET to the literal-colon URL, got {:?}",
        http.bearer_gets()
    );
}

/// Same leg, second call: the workflow reviewers read goes
/// out with the colon owner verbatim and the reviewers come back.
#[test]
fn scmsync_colon_owner_workflow_reviewers_issues_literal_colon_url() {
    let http = FakeHttpClient::new().with(
        "https://src.opensuse.org/api/v1/repos/devel:foo/foo/raw/workflow.config",
        r#"{
            // the reviewers for this repo
            "Reviewers": ["alice", "bob"],
        }"#,
    );
    let obs = crate::test_support::test_obs_client(&http);
    let gitea = GiteaClient::with_base(
        &http,
        "https://src.opensuse.org",
        geectl::auth::Credentials::Bearer {
            token: "test-token".into(),
        },
    )
    .expect("gitea client");
    let gateway = GeectlObsGateway::new(&obs).with_gitea(&gitea);
    assert_eq!(
        gateway
            .workflow_reviewers("devel:foo", "foo",)
            .expect("colon owner must reach the server, not fail validation"),
        vec!["alice".to_string(), "bob".to_string()]
    );
    assert!(
        http.bearer_gets()
            .iter()
            .any(|i| i
                == "https://src.opensuse.org/api/v1/repos/devel:foo/foo/raw/workflow.config"),
        "expected a GET to the literal-colon URL, got {:?}",
        http.bearer_gets()
    );
}

/// Same leg, fallback arm: a 404 on the colon owner's
/// workflow file falls back to the repo read, and the
/// reviewers read empty.
#[test]
fn scmsync_colon_owner_workflow_reviewers_404_falls_back_to_repo_get() {
    let http = FakeHttpClient::new()
        .with_status(
            "https://src.opensuse.org/api/v1/repos/devel:foo/foo/raw/workflow.config",
            404,
            "404 page not found",
        )
        .with(
            "https://src.opensuse.org/api/v1/repos/devel:foo/foo",
            r#"{"owner": {"login": "devel:foo"}, "name": "foo", "full_name": "devel:foo/foo", "default_branch": "factory", "private": false, "clone_url": "https://src.opensuse.org/devel:foo/foo.git", "ssh_url": "gitea@src.opensuse.org:devel:foo/foo.git"}"#,
        );
    let obs = crate::test_support::test_obs_client(&http);
    let gitea = GiteaClient::with_base(
        &http,
        "https://src.opensuse.org",
        geectl::auth::Credentials::Bearer {
            token: "test-token".into(),
        },
    )
    .expect("gitea client");
    let gateway = GeectlObsGateway::new(&obs).with_gitea(&gitea);
    assert_eq!(
        gateway
            .workflow_reviewers("devel:foo", "foo",)
            .expect("colon owner must reach the server, not fail validation"),
        Vec::<String>::new()
    );
    assert!(
        http.bearer_gets()
            .iter()
            .any(|i| i == "https://src.opensuse.org/api/v1/repos/devel:foo/foo"),
        "expected the fallback repo GET, got {:?}",
        http.bearer_gets()
    );
}
