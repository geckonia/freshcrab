use super::*;
use crate::http::FakeHttpClient;
use crate::queue::Queue;
use crate::test_support::{FakeSource, live, tmp_path};
use geectl::error::ErrorKind;
use geectl::obs::Request;
use geectl::pull_request::{PullRequest, PullRequestEndpoint, ReviewOpinion};

// -- Fakes -------------------------------------------------------

fn summary(
    reference: PullRequestRef,
    author: &str,
    status: PullRequestStatus,
) -> PullRequestSummary {
    PullRequestSummary {
        reference,
        title: format!("title for {author}"),
        author: author.to_string(),
        status,
        source: PullRequestEndpoint {
            repository: "home:alice/foo".to_string(),
            branch: None,
            commit: None,
        },
        target: PullRequestEndpoint {
            repository: "devel:foo/foo".to_string(),
            branch: None,
            commit: None,
        },
        action_count: 1,
    }
}

fn pull_request(
    reference: PullRequestRef,
    author: &str,
    reviews: Vec<ReviewOpinion>,
    commit: Option<&str>,
) -> PullRequest {
    PullRequest {
        reference,
        title: "title".to_string(),
        description: String::new(),
        author: author.to_string(),
        status: PullRequestStatus::Open,
        draft: false,
        merged: false,
        mergeable: None,
        merge_base: None,
        source: PullRequestEndpoint {
            repository: "home:alice/foo".to_string(),
            branch: None,
            commit: commit.map(|c| c.to_string()),
        },
        target: PullRequestEndpoint {
            repository: "devel:foo/foo".to_string(),
            branch: None,
            commit: None,
        },
        action_count: 1,
        actions: Vec::new(),
        reviews,
        labels: Vec::new(),
    }
}

fn opinion(reviewer: &str, group: Option<&str>, team_id: Option<i64>) -> ReviewOpinion {
    ReviewOpinion {
        reviewer: reviewer.to_string(),
        team_id,
        group: group.map(|g| g.to_string()),
        event_id: None,
        commit_id: None,
        state: OpinionState::Asked,
        comment: String::new(),
        when: None,
    }
}

fn geectl_error(message: &str) -> GeectlError {
    GeectlError::new(geectl::error::ErrorKind::ServerError, message.to_string())
}

#[test]
fn fetch_final_states_wrapper_renders_like_the_old_function() {
    // The implementation is `fetch_final_requests` +
    // `render_final_state`; the wrapper keeps this exported
    // name working, with its contract (rendered strings,
    // "final state unknown" on a fetch failure).
    fn request(id: u64, state: geectl::obs::RequestState, who: &str, comment: &str) -> Request {
        Request {
            id,
            creator: "freshcrab".to_string(),
            title: None,
            description: String::new(),
            actions: Vec::new(),
            action_diffs: Vec::new(),
            priority: None,
            state: geectl::obs::RequestStateInfo {
                name: state,
                who: who.to_string(),
                when: String::new(),
                created: None,
                superseded_by: None,
                approver: None,
                comment: comment.to_string(),
            },
            reviews: Vec::new(),
            history: Vec::new(),
            accept_at: None,
        }
    }
    let source = FakeSource::new(vec![])
        .with_obs_request(
            1400001,
            Ok(request(
                1400001,
                geectl::obs::RequestState::Declined,
                "carol",
                "please fix the spec",
            )),
        )
        .with_obs_request(
            1400002,
            Ok(request(
                1400002,
                geectl::obs::RequestState::Accepted,
                "dave",
                "",
            )),
        )
        .with_obs_request(1400003, Err(geectl_error("boom")));
    let states = fetch_final_states(&source, &[1400001, 1400002, 1400003]);
    assert_eq!(states.len(), 3);
    assert_eq!(
        states[0],
        (
            1400001,
            "declined by carol: \"please fix the spec\"".to_string()
        )
    );
    assert_eq!(states[1], (1400002, "accepted by dave".to_string()));
    assert!(states[2].1.starts_with("final state unknown:"));
    assert!(states[2].1.contains("boom"));
}

struct FakeHeads {
    current: BTreeMap<String, String>,
    files: BTreeMap<String, BTreeMap<String, Option<String>>>,
}

impl FakeHeads {
    fn new() -> Self {
        FakeHeads {
            current: BTreeMap::new(),
            files: BTreeMap::new(),
        }
    }
}

impl SourceHead for FakeHeads {
    fn files_at(
        &self,
        project: &str,
        package: &str,
        rev: Option<&str>,
    ) -> Result<SourceListing, GeectlError> {
        let key = match rev {
            Some(rev) => format!("{project}/{package}@{rev}"),
            None => format!("{project}/{package}@current"),
        };
        // The current revision is known only for the current
        // listing; a pinned listing's srcmd5 is unused.
        let srcmd5 = match rev {
            Some(_) => None,
            None => self.current.get(&format!("{project}/{package}")).cloned(),
        };
        Ok((srcmd5, self.files.get(&key).cloned().unwrap_or_default()))
    }
}

struct FakeProbe {
    name: &'static str,
    read: SourceRead,
}

impl SourceProbe for FakeProbe {
    fn source_name(&self) -> &'static str {
        self.name
    }

    fn probe(&self, _package: &str) -> SourceRead {
        self.read.clone()
    }
}

#[test]
fn collector_probe_reads_insane_candidate_as_lost() {
    // The discovery probe discards the version, but an
    // insane candidate is still a garbage answer: it
    // must not mark the source answered/determined.
    struct InsaneCollector;
    impl Collector for InsaneCollector {
        fn name(&self) -> &'static str {
            "canned"
        }
        fn latest_version(&self, _package: &str) -> Result<VersionOutcome, crate::http::HttpError> {
            Ok(VersionOutcome::Found(crate::collectors::Candidate {
                collector: "canned",
                version: "1.0/foo".to_string(),
                multi_source: true,
            }))
        }
    }
    let probe = CollectorProbe::new(InsaneCollector);
    assert!(matches!(probe.probe("foo"), SourceRead::Lost(_)));
}

#[test]
fn collector_probe_reads_panicking_collector_as_lost() {
    struct PanickingCollector;
    impl Collector for PanickingCollector {
        fn name(&self) -> &'static str {
            "canned"
        }
        fn latest_version(&self, _package: &str) -> Result<VersionOutcome, crate::http::HttpError> {
            panic!("garbage answer")
        }
    }
    let probe = CollectorProbe::new(PanickingCollector);
    assert!(matches!(probe.probe("foo"), SourceRead::Lost(_)));
}

#[test]
fn reviewers_missing_package_meta_keeps_project_reviewers() {
    // A new package has no package meta yet (404): the project
    // reviewers still count, instead of the whole read failing
    // (which forced Unknown/CheckFailed and blocked the package).
    let http = FakeHttpClient::new()
        .with(
            "https://api.opensuse.org/source/devel:foo/_meta",
            "<project name=\"devel:foo\"><person userid=\"alice\" role=\"reviewer\"/></project>",
        )
        .with_status(
            "https://api.opensuse.org/source/devel:foo/foo/_meta",
            404,
            "not found",
        );
    let obs = crate::test_support::test_obs_client(&http);
    let holders = obs.reviewers("devel:foo", "foo").unwrap();
    assert_eq!(holders, vec!["alice".to_string()]);
}

#[test]
fn reviewers_package_meta_error_still_fails() {
    // Only a 404 reads as empty: any other package-meta failure
    // still fails loudly, never "no reviewer role".
    let http = FakeHttpClient::new()
        .with(
            "https://api.opensuse.org/source/devel:foo/_meta",
            "<project name=\"devel:foo\"><person userid=\"alice\" role=\"reviewer\"/></project>",
        )
        .with_status(
            "https://api.opensuse.org/source/devel:foo/foo/_meta",
            500,
            "boom",
        );
    let obs = crate::test_support::test_obs_client(&http);
    assert!(obs.reviewers("devel:foo", "foo").is_err());
}

#[test]
fn source_head_files_at_presents_a_rejected_credential_once() {
    // The status view's STALE check reads the source listing
    // per row: a 401 on the first row's listing is noted at
    // the presentation site, so the next row's listing is
    // refused without presenting the rejected credential
    // again, row after row in one status run.
    let _ = crate::error::take_auth_rejection();
    let http = FakeHttpClient::new().with_status(
        "https://api.opensuse.org/source/devel:foo/foo",
        401,
        "unauthorized",
    );
    let obs = crate::test_support::test_obs_client(&http);
    let first = obs.files_at("devel:foo", "foo", None).unwrap_err();
    assert_eq!(first.kind(), ErrorKind::AuthFailed);
    assert!(crate::error::auth_rejection_noted());
    let second = obs.files_at("devel:foo", "bar", None).unwrap_err();
    assert_eq!(second.kind(), ErrorKind::AuthFailed);
    assert_eq!(
        http.authed_gets().len(),
        1,
        "the rejected credential presented once"
    );
    let _ = crate::error::take_auth_rejection();
}

#[test]
fn project_maintainers_expands_group_grants_to_member_logins() {
    // The leaf flattens persons and groups: alice maintains
    // directly, factory-maintainers maintains as a group, and
    // alice repeats as an ancestor-project maintainer. The
    // group expands to carol and dave; the result is sorted
    // and deduped.
    let http = FakeHttpClient::new()
        .with(
            "https://api.opensuse.org/search/owner?project=devel%3Afoo",
            "<collection matches=\"2\">\
            <owner rootproject=\"\" project=\"devel:foo\">\
            <person name=\"alice\" role=\"maintainer\"/>\
            <group name=\"factory-maintainers\" role=\"maintainer\"/>\
            <person name=\"mallory\" role=\"bugowner\"/>\
            </owner>\
            <owner rootproject=\"\" project=\"openSUSE\">\
            <person name=\"alice\" role=\"maintainer\"/>\
            </owner>\
            </collection>",
        )
        .with(
            "https://api.opensuse.org/person/alice",
            "<person><login>alice</login><email>alice@example.com</email>\
            <realname>Alice</realname><state>confirmed</state></person>",
        )
        .with(
            "https://api.opensuse.org/person/mallory",
            "<person><login>mallory</login><email>mallory@example.com</email>\
            <state>confirmed</state></person>",
        )
        .with(
            "https://api.opensuse.org/group/factory-maintainers",
            "<group><title>Factory Maintainers</title>\
            <person userid=\"carol\"/><person userid=\"dave\"/></group>",
        );
    let obs = crate::test_support::test_obs_client_as(&http, "bob");
    assert_eq!(
        ProjectMetaRead::project_maintainers(&obs, "devel:foo", &GroupMembershipCache::new())
            .unwrap(),
        ["alice".to_string(), "carol".to_string(), "dave".to_string()]
            .into_iter()
            .collect::<BTreeSet<String>>()
    );
}

#[test]
fn project_maintainers_reads_group_members_once_per_cache() {
    // Two reads sharing one membership cache fetch the
    // group's members once: the second read reuses the
    // cached members instead of re-reading the group.
    let http = FakeHttpClient::new()
        .with(
            "https://api.opensuse.org/search/owner?project=devel%3Afoo",
            "<collection matches=\"2\">\
            <owner rootproject=\"\" project=\"devel:foo\">\
            <person name=\"alice\" role=\"maintainer\"/>\
            <group name=\"factory-maintainers\" role=\"maintainer\"/>\
            <person name=\"mallory\" role=\"bugowner\"/>\
            </owner>\
            <owner rootproject=\"\" project=\"openSUSE\">\
            <person name=\"alice\" role=\"maintainer\"/>\
            </owner>\
            </collection>",
        )
        .with(
            "https://api.opensuse.org/person/alice",
            "<person><login>alice</login><email>alice@example.com</email>\
            <realname>Alice</realname><state>confirmed</state></person>",
        )
        .with(
            "https://api.opensuse.org/person/mallory",
            "<person><login>mallory</login><email>mallory@example.com</email>\
            <state>confirmed</state></person>",
        )
        .with(
            "https://api.opensuse.org/group/factory-maintainers",
            "<group><title>Factory Maintainers</title>\
            <person userid=\"carol\"/><person userid=\"dave\"/></group>",
        );
    let obs = crate::test_support::test_obs_client_as(&http, "bob");
    let memberships = GroupMembershipCache::new();
    let expected = ["alice".to_string(), "carol".to_string(), "dave".to_string()]
        .into_iter()
        .collect::<BTreeSet<String>>();
    assert_eq!(
        ProjectMetaRead::project_maintainers(&obs, "devel:foo", &memberships).unwrap(),
        expected
    );
    assert_eq!(
        ProjectMetaRead::project_maintainers(&obs, "devel:foo", &memberships).unwrap(),
        expected
    );
    assert_eq!(
        http.authed_gets()
            .iter()
            .filter(|url| url.contains("/group/factory-maintainers"))
            .count(),
        1
    );
}

#[test]
fn project_maintainers_keeps_a_colliding_person_grant() {
    // A person and a group share the id `team`: the person
    // grant is kept alongside the group expansion instead of
    // being dropped. No group directory stub: the
    // split-owners read must not consult it at all, so any
    // directory read errors on the unstubbed URL.
    let http = FakeHttpClient::new()
        .with(
            "https://api.opensuse.org/search/owner?project=devel%3Afoo",
            "<collection matches=\"1\">\
            <owner rootproject=\"\" project=\"devel:foo\">\
            <person name=\"team\" role=\"maintainer\"/>\
            <group name=\"team\" role=\"maintainer\"/>\
            </owner>\
            </collection>",
        )
        .with(
            "https://api.opensuse.org/person/team",
            "<person><login>team</login><email>team@example.com</email>\
            <realname>Team</realname><state>confirmed</state></person>",
        )
        .with(
            "https://api.opensuse.org/group/team",
            "<group><title>Team</title>\
            <person userid=\"carol\"/></group>",
        );
    let obs = crate::test_support::test_obs_client_as(&http, "bob");
    assert_eq!(
        ProjectMetaRead::project_maintainers(&obs, "devel:foo", &GroupMembershipCache::new())
            .unwrap(),
        ["carol".to_string(), "team".to_string()]
            .into_iter()
            .collect::<BTreeSet<String>>()
    );
}

#[test]
fn project_maintainers_group_read_failure_fails_closed() {
    // The group member read fails: the whole read errors,
    // never "not a maintainer".
    let http = FakeHttpClient::new()
        .with(
            "https://api.opensuse.org/search/owner?project=devel%3Afoo",
            "<collection matches=\"1\">\
            <owner rootproject=\"\" project=\"devel:foo\">\
            <group name=\"factory-maintainers\" role=\"maintainer\"/>\
            </owner>\
            </collection>",
        )
        .with_status(
            "https://api.opensuse.org/group/factory-maintainers",
            500,
            "boom",
        );
    let obs = crate::test_support::test_obs_client_as(&http, "bob");
    assert!(
        ProjectMetaRead::project_maintainers(&obs, "devel:foo", &GroupMembershipCache::new())
            .is_err()
    );
}

#[test]
fn project_maintainers_without_credentials_fails() {
    // The owner search behind the read needs OBS credentials:
    // without them the read fails before any request.
    let http = FakeHttpClient::new();
    let obs = crate::test_support::test_obs_client(&http);
    assert!(
        ProjectMetaRead::project_maintainers(&obs, "devel:foo", &GroupMembershipCache::new())
            .is_err()
    );
}

#[test]
fn expand_maintainer_logins_expands_groups_sorts_and_dedupes() {
    let roles = vec![
        NamedRole {
            name: "bob".to_string(),
            role: "maintainer".to_string(),
            email: None,
            realname: None,
        },
        NamedRole {
            name: "team".to_string(),
            role: "maintainer".to_string(),
            email: None,
            realname: None,
        },
        NamedRole {
            name: "bob".to_string(),
            role: "maintainer".to_string(),
            email: None,
            realname: None,
        },
    ];
    let groups: BTreeSet<String> = ["team".to_string()].into_iter().collect();
    let logins = expand_maintainer_logins(roles, &groups, |group| {
        assert_eq!(group, "team");
        Ok::<Vec<String>, GeectlError>(vec!["carol".to_string(), "dave".to_string()])
    })
    .unwrap();
    assert_eq!(
        logins,
        ["bob".to_string(), "carol".to_string(), "dave".to_string()]
            .into_iter()
            .collect::<BTreeSet<String>>()
    );
}

#[test]
fn expand_maintainer_logins_empty_group_expands_to_nothing() {
    let roles = vec![NamedRole {
        name: "team".to_string(),
        role: "maintainer".to_string(),
        email: None,
        realname: None,
    }];
    let groups: BTreeSet<String> = ["team".to_string()].into_iter().collect();
    let logins = expand_maintainer_logins(roles, &groups, |_| {
        Ok::<Vec<String>, GeectlError>(Vec::new())
    })
    .unwrap();
    assert!(logins.is_empty());
}

#[test]
fn expand_maintainer_logins_member_failure_is_an_error() {
    let roles = vec![NamedRole {
        name: "team".to_string(),
        role: "maintainer".to_string(),
        email: None,
        realname: None,
    }];
    let groups: BTreeSet<String> = ["team".to_string()].into_iter().collect();
    assert!(expand_maintainer_logins(roles, &groups, |_| Err(geectl_error("boom"))).is_err());
}

#[test]
fn expand_maintainer_logins_reads_each_group_once() {
    let roles = vec![
        NamedRole {
            name: "team".to_string(),
            role: "maintainer".to_string(),
            email: None,
            realname: None,
        },
        NamedRole {
            name: "team".to_string(),
            role: "maintainer".to_string(),
            email: None,
            realname: None,
        },
    ];
    let groups: BTreeSet<String> = ["team".to_string()].into_iter().collect();
    let calls = std::cell::Cell::new(0);
    let logins = expand_maintainer_logins(roles, &groups, |_| {
        calls.set(calls.get() + 1);
        Ok::<Vec<String>, GeectlError>(vec!["carol".to_string()])
    })
    .unwrap();
    assert_eq!(calls.get(), 1);
    assert_eq!(
        logins,
        ["carol".to_string()]
            .into_iter()
            .collect::<BTreeSet<String>>()
    );
}

#[test]
fn expand_maintainer_logins_keeps_a_colliding_person_grant() {
    // A person and a group share the id `team`: the person
    // entry carries its whois email, so the person grant is
    // kept alongside the group expansion instead of being
    // dropped.
    let roles = vec![
        NamedRole {
            name: "team".to_string(),
            role: "maintainer".to_string(),
            email: Some("team@example.com".to_string()),
            realname: None,
        },
        NamedRole {
            name: "team".to_string(),
            role: "maintainer".to_string(),
            email: None,
            realname: None,
        },
    ];
    let groups: BTreeSet<String> = ["team".to_string()].into_iter().collect();
    let logins = expand_maintainer_logins(roles, &groups, |group| {
        assert_eq!(group, "team");
        Ok::<Vec<String>, GeectlError>(vec!["carol".to_string()])
    })
    .unwrap();
    assert_eq!(
        logins,
        ["carol".to_string(), "team".to_string()]
            .into_iter()
            .collect::<BTreeSet<String>>()
    );
}

#[test]
fn expand_maintainer_logins_never_grants_a_group_id() {
    // A group-only grant: the entry carries no whois data, so
    // the group id itself is not a login — only its members
    // are. A group id equal to a login never grants.
    let roles = vec![NamedRole {
        name: "team".to_string(),
        role: "maintainer".to_string(),
        email: None,
        realname: None,
    }];
    let groups: BTreeSet<String> = ["team".to_string()].into_iter().collect();
    let logins = expand_maintainer_logins(roles, &groups, |_| {
        Ok::<Vec<String>, GeectlError>(vec!["carol".to_string()])
    })
    .unwrap();
    assert_eq!(
        logins,
        ["carol".to_string()]
            .into_iter()
            .collect::<BTreeSet<String>>()
    );
}

#[test]
fn expand_maintainer_logins_infallible_member_read_has_no_error_arm() {
    // A member read that cannot fail — a pre-read map
    // lookup — returns `Result<_, Infallible>`: the
    // expansion carries no dead error arm.
    let roles = vec![NamedRole {
        name: "team".to_string(),
        role: "maintainer".to_string(),
        email: None,
        realname: None,
    }];
    let groups: BTreeSet<String> = ["team".to_string()].into_iter().collect();
    let members: BTreeMap<String, Vec<String>> = [("team".to_string(), vec!["carol".to_string()])]
        .into_iter()
        .collect();
    let logins = match expand_maintainer_logins(roles, &groups, |group| {
        Ok::<Vec<String>, std::convert::Infallible>(members.get(group).cloned().unwrap_or_default())
    }) {
        Ok(logins) => logins,
        Err(never) => match never {},
    };
    assert_eq!(
        logins,
        ["carol".to_string()]
            .into_iter()
            .collect::<BTreeSet<String>>()
    );
}

#[test]
fn unknown_reason_stability_classifies_stable_and_transient() {
    // Stable reasons are properties of the item's own data:
    // an unparsable target, an unprovable grant, an ask shape
    // the daemon cannot evaluate, a team ask with no
    // verifiable identity. Everything else is transient: a
    // read that may succeed next run. The default is
    // transient: a reason added later fails closed until it
    // is classified here.
    for reason in [
        "target repository is not project/package",
        "unprovable maintainer grant for carol: the entry collides with a group id and carries neither whois email nor realname",
        "unrecognized review target part: \"group foo\"",
        "team review @reviewers carries no team id: membership cannot be verified",
        "team review reviewers carries no resolvable org: membership cannot be verified",
        "team review carries no team slug: membership cannot be verified",
    ] {
        assert!(UnknownItem::reason_is_stable(reason), "{reason} is stable");
    }
    for reason in [
        "detail budget reached",
        "detail fetch failed: gone",
        "maintainer read failed: gone",
        "group list read failed: gone",
        "team membership read failed: gone",
        "project maintainer read failed: gone",
        "some new reason nobody classified yet",
    ] {
        assert!(
            !UnknownItem::reason_is_stable(reason),
            "{reason} is transient"
        );
    }
}

#[test]
fn seen_handles_cover_kept_rows_not_cap_dropped_ones() {
    // The durable unknown-items list prunes against the kept
    // rows: a cap-dropped row never got a fresh detail read,
    // so it must not prune a listed item. The unknown items
    // carry the summary target for the human-review summary.
    let source = FakeSource::new(vec![
        summary(PullRequestRef::Obs(1), "bob", PullRequestStatus::Open),
        summary(PullRequestRef::Obs(2), "bob", PullRequestStatus::Open),
        summary(PullRequestRef::Obs(3), "bob", PullRequestStatus::Open),
    ])
    .with_search(
        PullRequestBackend::Gitea,
        Ok(vec![
            summary(
                PullRequestRef::Gitea {
                    owner: "alice".to_string(),
                    repo: "foo".to_string(),
                    number: 1,
                },
                "bob",
                PullRequestStatus::Open,
            ),
            summary(
                PullRequestRef::Gitea {
                    owner: "alice".to_string(),
                    repo: "foo".to_string(),
                    number: 2,
                },
                "bob",
                PullRequestStatus::Open,
            ),
            summary(
                PullRequestRef::Gitea {
                    owner: "alice".to_string(),
                    repo: "foo".to_string(),
                    number: 3,
                },
                "bob",
                PullRequestStatus::Open,
            ),
        ]),
    );
    let mut lookups = 0usize;
    let discovery = reviewer_discovery_split(
        &source,
        &source,
        &source,
        Some("carol"),
        Some("carol"),
        2,
        10,
        &mut lookups,
        None,
    );
    assert!(matches!(
        discovery.obs_leg,
        LegOutcome::Truncated { shown: 2 }
    ));
    assert!(matches!(
        discovery.gitea_leg,
        LegOutcome::Truncated { shown: 2 }
    ));
    assert_eq!(discovery.seen_handles.len(), 4);
    assert!(discovery.seen_handles.contains("obs:1"));
    assert!(discovery.seen_handles.contains("obs:2"));
    assert!(!discovery.seen_handles.contains("obs:3"));
    assert!(discovery.seen_handles.contains("gitea:alice/foo#1"));
    assert!(discovery.seen_handles.contains("gitea:alice/foo#2"));
    assert!(!discovery.seen_handles.contains("gitea:alice/foo#3"));
    assert_eq!(discovery.unknown_items.len(), 4);
    for item in &discovery.unknown_items {
        assert_eq!(item.target, "devel:foo/foo");
    }
}

// -- Reviewer discovery ------------------------------------------

#[test]
fn listed_gitea_unknown_survives_a_skipped_read_back() {
    // A listed Gitea unknown whose
    // detail read-back 404s survives the poll that never observed
    // it — the search adapter errors on a nonempty skipped_items,
    // so the leg reads UNKNOWN and the poll is incomplete — and
    // retires only on a subsequent complete empty search.
    let path = tmp_path("skipped-read-back");
    let mut store = Queue::open(&path).unwrap();
    let handle = "gitea:alice/foo#1".to_string();
    let (added, _) = store.merge_unknown_items(
        "default",
        &[UnknownItem {
            handle: handle.clone(),
            target: "devel:foo/foo".to_string(),
            reason: "target repository is not project/package".to_string(),
        }],
        &BTreeSet::new(),
        true,
        "2026-12-15T09:00:00Z",
        &live(),
    );
    assert_eq!(added, 1);
    assert_eq!(store.unknown_items().len(), 1);

    // Poll 1: the Gitea search fails the way the adapter fails
    // a skipped read-back; the OBS leg lists nothing.
    let source = FakeSource::new(vec![])
        .with_search(PullRequestBackend::Obs, Ok(vec![]))
        .with_search_error(GeectlError::new(
            ErrorKind::ServerError,
            "pull-request search skipped 1 item(s) on a failed read-back (gitea:alice/foo#1: pull request not found)",
        ));
    let mut lookups = 0usize;
    let discovery = reviewer_discovery_split(
        &source,
        &source,
        &source,
        Some("carol"),
        Some("carol"),
        10,
        10,
        &mut lookups,
        None,
    );
    assert!(matches!(discovery.obs_leg, LegOutcome::Known));
    assert!(matches!(discovery.gitea_leg, LegOutcome::Unknown(_)));
    assert!(!discovery.seen_handles.contains(&handle));
    // The pipeline's completeness read: every leg Known.
    let poll_complete = discovery.obs_leg.is_known()
        && discovery.gitea_leg.is_known()
        && discovery.github_leg.is_known()
        && discovery.gitlab_leg.is_known();
    assert!(!poll_complete);
    let (_, removed) = store.merge_unknown_items(
        "default",
        &discovery.unknown_items,
        &discovery.seen_handles,
        poll_complete,
        "2026-12-15T09:30:00Z",
        &live(),
    );
    assert_eq!(removed, 0);
    assert_eq!(store.unknown_items().len(), 1);

    // Poll 2: a subsequent complete empty search retires it.
    let source = FakeSource::new(vec![])
        .with_search(PullRequestBackend::Obs, Ok(vec![]))
        .with_search(PullRequestBackend::Gitea, Ok(vec![]));
    let mut lookups = 0usize;
    let discovery = reviewer_discovery_split(
        &source,
        &source,
        &source,
        Some("carol"),
        Some("carol"),
        10,
        10,
        &mut lookups,
        None,
    );
    assert!(matches!(discovery.obs_leg, LegOutcome::Known));
    assert!(matches!(discovery.gitea_leg, LegOutcome::Known));
    let poll_complete = discovery.obs_leg.is_known()
        && discovery.gitea_leg.is_known()
        && discovery.github_leg.is_known()
        && discovery.gitlab_leg.is_known();
    assert!(poll_complete);
    let (_, removed) = store.merge_unknown_items(
        "default",
        &discovery.unknown_items,
        &discovery.seen_handles,
        poll_complete,
        "2026-12-15T10:00:00Z",
        &live(),
    );
    assert_eq!(removed, 1);
    assert!(store.unknown_items().is_empty());
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(format!("{path}.lock"));
}

#[test]
fn reviewer_buckets_and_own_drop() {
    let mut source = FakeSource::new(vec![]);
    let obs_a = summary(PullRequestRef::Obs(1), "alice", PullRequestStatus::Open);
    let obs_b = summary(PullRequestRef::Obs(2), "bob", PullRequestStatus::Open);
    let obs_own = summary(PullRequestRef::Obs(3), "carol", PullRequestStatus::Open);
    source = source.with_search(
        PullRequestBackend::Obs,
        Ok(vec![obs_a.clone(), obs_b.clone(), obs_own.clone()]),
    );
    source = source.with_show(
        "obs:1",
        Ok(pull_request(PullRequestRef::Obs(1), "alice", vec![], None)),
    );
    source = source.with_show(
        "obs:2",
        Ok(pull_request(
            PullRequestRef::Obs(2),
            "bob",
            vec![opinion("user carol", None, None)],
            None,
        )),
    );
    source = source.with_maintainers(
        "devel:foo",
        "foo",
        Ok(vec![NamedRole {
            name: "carol".to_string(),
            role: "maintainer".to_string(),
            email: None,
            realname: None,
        }]),
    );
    let discovery = reviewer_discovery(&source, &source, "carol", 0, 10);
    assert!(discovery.is_complete());
    assert_eq!(discovery.bucket_a.len(), 1);
    assert_eq!(discovery.bucket_a[0].reference, PullRequestRef::Obs(1));
    assert_eq!(discovery.bucket_b.len(), 1);
    assert_eq!(discovery.bucket_b[0].reference, PullRequestRef::Obs(2));
    assert!(discovery.unknown_items.is_empty());
}

#[test]
fn reviewer_bucket_b_project_ask_matches_listed_maintainer() {
    // A `project devel:foo` ask buckets the item when the
    // project-maintainer list holds the user — the group
    // expansion in the production impl feeds this list.
    let mut source = FakeSource::new(vec![]);
    let obs_b = summary(PullRequestRef::Obs(2), "bob", PullRequestStatus::Open);
    source = source.with_search(PullRequestBackend::Obs, Ok(vec![obs_b.clone()]));
    source = source.with_show(
        "obs:2",
        Ok(pull_request(
            PullRequestRef::Obs(2),
            "bob",
            vec![opinion("project devel:foo", None, None)],
            None,
        )),
    );
    source = source.with_meta_project_maintainers("devel:foo", vec!["carol".to_string()]);
    let discovery = reviewer_discovery(&source, &source, "carol", 0, 10);
    assert!(discovery.is_complete());
    assert_eq!(discovery.bucket_b.len(), 1);
    assert_eq!(discovery.bucket_b[0].reference, PullRequestRef::Obs(2));
    assert!(discovery.unknown_items.is_empty());
}

#[test]
fn user_maintains_package_through_a_group_grant() {
    let mut source = FakeSource::new(vec![]);
    source = source.with_maintainers(
        "devel:foo",
        "foo",
        Ok(vec![NamedRole {
            name: "team".to_string(),
            role: "maintainer".to_string(),
            email: None,
            realname: None,
        }]),
    );
    source = source.with_group_list(vec!["team".to_string()]);
    source = source.with_group_members("team", Ok(vec!["carol".to_string()]));
    let mut lookups = 0;
    let mut directory = GroupDirectory::new(&source);
    let memberships = GroupMembershipCache::new();
    assert!(
        user_maintains_package(
            &source,
            "carol",
            "devel:foo",
            "foo",
            &mut directory,
            &memberships,
            &mut lookups,
            10
        )
        .unwrap()
    );
    assert!(
        !user_maintains_package(
            &source,
            "mallory",
            "devel:foo",
            "foo",
            &mut directory,
            &memberships,
            &mut lookups,
            10
        )
        .unwrap()
    );
    assert_eq!(source.group_members_calls(), 1);
}

#[test]
fn package_group_match_does_not_mask_a_later_failure() {
    let roles = ["team", "unavailable"]
        .into_iter()
        .map(|name| NamedRole {
            name: name.into(),
            role: "maintainer".into(),
            email: None,
            realname: None,
        })
        .collect();
    let source = FakeSource::new(vec![])
        .with_maintainers("devel:foo", "foo", Ok(roles))
        .with_group_list(vec!["team".into(), "unavailable".into()])
        .with_group_members("team", Ok(vec!["carol".into()]))
        .with_group_members("unavailable", Err(geectl_error("offline")));
    let mut directory = GroupDirectory::new(&source);
    let memberships = GroupMembershipCache::new();
    let mut lookups = 0;
    for _ in 0..2 {
        let reason = user_maintains_package(
            &source,
            "carol",
            "devel:foo",
            "foo",
            &mut directory,
            &memberships,
            &mut lookups,
            2,
        )
        .unwrap_err();
        assert!(reason.starts_with("maintainer read failed:"));
        assert!(reason.contains("offline"));
    }
    assert_eq!(source.group_members_calls(), 3);
    assert_eq!(lookups, 2);
}

#[test]
fn user_maintains_package_direct_yes_skips_unrelated_groups() {
    // A proven direct Yes short-circuits before expanding
    // unrelated groups: the group member read
    // fails, but the direct grant already proves the answer,
    // so the expansion never runs and the answer stays Yes.
    let mut source = FakeSource::new(vec![]);
    source = source.with_maintainers(
        "devel:foo",
        "foo",
        Ok(vec![
            NamedRole {
                name: "carol".to_string(),
                role: "maintainer".to_string(),
                email: None,
                realname: None,
            },
            NamedRole {
                name: "team".to_string(),
                role: "maintainer".to_string(),
                email: None,
                realname: None,
            },
        ]),
    );
    source = source.with_group_list(vec!["team".to_string()]);
    // No group_members answer for `team`: any expansion of it
    // fails, so reaching the expansion fails the test.
    let mut lookups = 0;
    let mut directory = GroupDirectory::new(&source);
    assert!(
        user_maintains_package(
            &source,
            "carol",
            "devel:foo",
            "foo",
            &mut directory,
            &GroupMembershipCache::new(),
            &mut lookups,
            10
        )
        .unwrap()
    );
}

#[test]
fn user_maintains_package_colliding_person_grant_is_unknown() {
    // A maintainer entry for `user` itself that collides with
    // a group id and carries neither whois email nor realname
    // is unprovable: the flattened list cannot
    // tell the person grant from the group grant, so the read
    // errs — UNKNOWN — instead of answering No. A group member
    // still reads Yes through the group grant, and an unrelated
    // login still reads No.
    let mut source = FakeSource::new(vec![]);
    source = source.with_maintainers(
        "devel:foo",
        "foo",
        Ok(vec![NamedRole {
            name: "team".to_string(),
            role: "maintainer".to_string(),
            email: None,
            realname: None,
        }]),
    );
    source = source.with_group_list(vec!["team".to_string()]);
    source = source.with_group_members("team", Ok(vec!["carol".to_string()]));
    let mut lookups = 0;
    let mut directory = GroupDirectory::new(&source);
    assert!(
        user_maintains_package(
            &source,
            "team",
            "devel:foo",
            "foo",
            &mut directory,
            &GroupMembershipCache::new(),
            &mut lookups,
            10
        )
        .is_err()
    );
    assert!(
        user_maintains_package(
            &source,
            "carol",
            "devel:foo",
            "foo",
            &mut directory,
            &GroupMembershipCache::new(),
            &mut lookups,
            10
        )
        .unwrap()
    );
    assert!(
        !user_maintains_package(
            &source,
            "mallory",
            "devel:foo",
            "foo",
            &mut directory,
            &GroupMembershipCache::new(),
            &mut lookups,
            10
        )
        .unwrap()
    );
}

#[test]
fn reviewer_discovery_reads_group_members_once_per_run() {
    // Two rows maintained through the same group read the
    // group's members once: the second row reuses the
    // per-run cache instead of re-reading the group.
    let mut source = FakeSource::new(vec![]);
    let obs_a = summary(PullRequestRef::Obs(1), "alice", PullRequestStatus::Open);
    let obs_b = summary(PullRequestRef::Obs(2), "bob", PullRequestStatus::Open);
    source = source.with_search(
        PullRequestBackend::Obs,
        Ok(vec![obs_a.clone(), obs_b.clone()]),
    );
    source = source.with_show(
        "obs:1",
        Ok(pull_request(PullRequestRef::Obs(1), "alice", vec![], None)),
    );
    source = source.with_show(
        "obs:2",
        Ok(pull_request(PullRequestRef::Obs(2), "bob", vec![], None)),
    );
    source = source.with_maintainers(
        "devel:foo",
        "foo",
        Ok(vec![NamedRole {
            name: "team".to_string(),
            role: "maintainer".to_string(),
            email: None,
            realname: None,
        }]),
    );
    source = source.with_group_list(vec!["team".to_string()]);
    source = source.with_group_members("team", Ok(vec!["carol".to_string()]));
    let discovery = reviewer_discovery(&source, &source, "carol", 0, 10);
    assert_eq!(discovery.bucket_a.len(), 2);
    assert!(discovery.unknown_items.is_empty());
    assert_eq!(source.group_members_calls(), 1);
}

#[test]
fn reviewer_colliding_person_grant_reads_unknown() {
    // The package maintainer entry for the user collides with
    // a group id and carries neither whois email nor realname:
    // the read is unprovable, so the item reads UNKNOWN
    // instead of dropping out of bucket A silently.
    let mut source = FakeSource::new(vec![]);
    let obs_a = summary(PullRequestRef::Obs(1), "alice", PullRequestStatus::Open);
    source = source.with_search(PullRequestBackend::Obs, Ok(vec![obs_a.clone()]));
    source = source.with_show(
        "obs:1",
        Ok(pull_request(PullRequestRef::Obs(1), "alice", vec![], None)),
    );
    source = source.with_maintainers(
        "devel:foo",
        "foo",
        Ok(vec![NamedRole {
            name: "team".to_string(),
            role: "maintainer".to_string(),
            email: None,
            realname: None,
        }]),
    );
    source = source.with_group_list(vec!["team".to_string()]);
    source = source.with_group_members("team", Ok(vec!["carol".to_string()]));
    let discovery = reviewer_discovery(&source, &source, "team", 0, 10);
    assert!(discovery.bucket_a.is_empty());
    assert_eq!(discovery.unknown_items.len(), 1);
}

#[test]
fn reviewer_bucket_a_package_maintainer_through_a_group_grant() {
    // Bucket A is a package maintainership: a group grant on
    // the package counts when the user is a group member.
    let mut source = FakeSource::new(vec![]);
    let obs_a = summary(PullRequestRef::Obs(1), "alice", PullRequestStatus::Open);
    source = source.with_search(PullRequestBackend::Obs, Ok(vec![obs_a.clone()]));
    source = source.with_show(
        "obs:1",
        Ok(pull_request(PullRequestRef::Obs(1), "alice", vec![], None)),
    );
    source = source.with_maintainers(
        "devel:foo",
        "foo",
        Ok(vec![NamedRole {
            name: "team".to_string(),
            role: "maintainer".to_string(),
            email: None,
            realname: None,
        }]),
    );
    source = source.with_group_list(vec!["team".to_string()]);
    source = source.with_group_members("team", Ok(vec!["carol".to_string()]));
    let discovery = reviewer_discovery(&source, &source, "carol", 0, 10);
    assert!(discovery.is_complete());
    assert_eq!(discovery.bucket_a.len(), 1);
    assert_eq!(discovery.bucket_a[0].reference, PullRequestRef::Obs(1));
    assert!(discovery.unknown_items.is_empty());
}

#[test]
fn reviewer_discovery_reads_the_group_directory_once_per_run() {
    // The group directory is read once per run, on first need,
    // and shared by every package-maintainer check:
    // two items for the same package cost one directory
    // read, not one per item.
    let mut source = FakeSource::new(vec![]);
    let obs_a = summary(PullRequestRef::Obs(1), "alice", PullRequestStatus::Open);
    let obs_b = summary(PullRequestRef::Obs(2), "bob", PullRequestStatus::Open);
    source = source.with_search(
        PullRequestBackend::Obs,
        Ok(vec![obs_a.clone(), obs_b.clone()]),
    );
    source = source.with_show(
        "obs:1",
        Ok(pull_request(PullRequestRef::Obs(1), "alice", vec![], None)),
    );
    source = source.with_show(
        "obs:2",
        Ok(pull_request(PullRequestRef::Obs(2), "bob", vec![], None)),
    );
    source = source.with_maintainers(
        "devel:foo",
        "foo",
        Ok(vec![NamedRole {
            name: "team".to_string(),
            role: "maintainer".to_string(),
            email: None,
            realname: None,
        }]),
    );
    source = source.with_group_list(vec!["team".to_string()]);
    source = source.with_group_members("team", Ok(vec!["carol".to_string()]));
    let discovery = reviewer_discovery(&source, &source, "carol", 0, 10);
    assert!(discovery.is_complete());
    assert_eq!(discovery.bucket_a.len(), 2);
    assert!(discovery.unknown_items.is_empty());
    assert_eq!(source.group_list_calls(), 1);
}

#[test]
fn reviewer_discovery_reads_the_group_directory_once_for_the_leg_filter() {
    // The leg resolves the user's groups once per run, so
    // the directory is read even here — but the whois-proven
    // direct grant still short-circuits the per-item
    // maintainer expansion: the one member read is the leg
    // resolution's, and the classifier adds none. The
    // directory holds a group literally named carol, so
    // the count pins the mechanism: without the short-
    // circuit the expansion would re-read the carol
    // group's members (count 2); with it the count stays 1.
    // (A non-colliding group would leave the count at 1
    // under every implementation.)
    let mut source = FakeSource::new(vec![]);
    source = source.with_group_list(vec!["carol".to_string()]);
    source = source.with_group_members("carol", Ok(vec!["carol".to_string()]));
    let obs_a = summary(PullRequestRef::Obs(1), "alice", PullRequestStatus::Open);
    source = source.with_search(PullRequestBackend::Obs, Ok(vec![obs_a.clone()]));
    source = source.with_show(
        "obs:1",
        Ok(pull_request(PullRequestRef::Obs(1), "alice", vec![], None)),
    );
    source = source.with_maintainers(
        "devel:foo",
        "foo",
        Ok(vec![NamedRole {
            name: "carol".to_string(),
            role: "maintainer".to_string(),
            email: Some("carol@example.com".to_string()),
            realname: None,
        }]),
    );
    let discovery = reviewer_discovery(&source, &source, "carol", 0, 10);
    assert!(discovery.is_complete());
    assert_eq!(discovery.bucket_a.len(), 1);
    assert!(discovery.unknown_items.is_empty());
    assert_eq!(source.group_list_calls(), 1);
    assert_eq!(source.group_members_calls(), 1);
}

#[test]
fn groups_of_user_not_found_still_listed_is_unknown() {
    // A listed group whose member read 404s while the group
    // is still listed fails the resolution: the leg reads
    // UNKNOWN rather than declaring the group set complete
    // without the group's members.
    let mut source = FakeSource::new(vec![]);
    source = source.with_group_list(vec!["team".to_string()]);
    source = source.with_group_members(
        "team",
        Err(geectl::error::GeectlError::new(
            geectl::error::ErrorKind::NotFound,
            "gone",
        )),
    );
    let mut directory = GroupDirectory::new(&source);
    assert!(
        groups_of_user(
            &source,
            "carol",
            &mut directory,
            &GroupMembershipCache::new()
        )
        .is_err()
    );
}

#[test]
fn groups_of_user_not_found_vanished_group_is_skipped() {
    // The same 404, but a fresh directory read no longer
    // lists the group: disappearance is established, so the
    // group contributes nothing and the resolution succeeds.
    let mut source = FakeSource::new(vec![]);
    source = source.with_group_list_sequence(vec![vec!["team".to_string()], vec![]]);
    source = source.with_group_members(
        "team",
        Err(geectl::error::GeectlError::new(
            geectl::error::ErrorKind::NotFound,
            "gone",
        )),
    );
    let mut directory = GroupDirectory::new(&source);
    assert_eq!(
        groups_of_user(
            &source,
            "carol",
            &mut directory,
            &GroupMembershipCache::new()
        )
        .unwrap(),
        Vec::<String>::new()
    );
}

#[test]
fn reviewer_discovery_group_member_not_found_reads_the_obs_leg_unknown() {
    // The acting user's group member read 404s while the
    // group is still listed: the OBS leg reads UNKNOWN,
    // never a user-only filter over an incomplete group set.
    let mut source = FakeSource::new(vec![]);
    source = source.with_group_list(vec!["team".to_string()]);
    source = source.with_group_members(
        "team",
        Err(geectl::error::GeectlError::new(
            geectl::error::ErrorKind::NotFound,
            "gone",
        )),
    );
    let discovery = reviewer_discovery(&source, &source, "carol", 0, 10);
    assert!(!discovery.is_complete());
    assert!(matches!(discovery.obs_leg, LegOutcome::Unknown(_)));
    assert!(
        discovery
            .warnings
            .iter()
            .any(|warning| warning.contains("group member read failed"))
    );
}

#[test]
fn scoped_discovery_drops_non_queued_rows_after_the_detail_fetch() {
    // A busy instance: three open requests, two for the queued
    // package `foo` and one for `bar`. Scoped to `foo`, both
    // `foo` rows classify and the leg reads Known — the `bar`
    // row costs a detail fetch (scope is decided on the fresh
    // detail target, not the summary) and is dropped there,
    // bucketing nothing. Unscoped with a row cap of 2, the leg
    // truncates at the third row.
    let mut source = FakeSource::new(vec![]);
    let foo_a = summary(PullRequestRef::Obs(1), "alice", PullRequestStatus::Open);
    let foo_b = summary(PullRequestRef::Obs(2), "bob", PullRequestStatus::Open);
    let mut bar = summary(PullRequestRef::Obs(3), "dave", PullRequestStatus::Open);
    bar.target.repository = "devel:bar/bar".to_string();
    source = source.with_search(
        PullRequestBackend::Obs,
        Ok(vec![foo_a.clone(), foo_b.clone(), bar]),
    );
    source = source.with_show(
        "obs:1",
        Ok(pull_request(PullRequestRef::Obs(1), "alice", vec![], None)),
    );
    source = source.with_show(
        "obs:2",
        Ok(pull_request(
            PullRequestRef::Obs(2),
            "bob",
            vec![opinion("user carol", None, None)],
            None,
        )),
    );
    let mut bar_detail = pull_request(PullRequestRef::Obs(3), "dave", vec![], None);
    bar_detail.target.repository = "devel:bar/bar".to_string();
    source = source.with_show("obs:3", Ok(bar_detail));
    source = source.with_maintainers(
        "devel:foo",
        "foo",
        Ok(vec![NamedRole {
            name: "carol".to_string(),
            role: "maintainer".to_string(),
            email: None,
            realname: None,
        }]),
    );
    let packages: BTreeSet<String> = ["foo".to_string()].into_iter().collect();
    let mut lookups = 0usize;
    let discovery = reviewer_discovery_split(
        &source,
        &source,
        &source,
        Some("carol"),
        Some("carol"),
        0,
        10,
        &mut lookups,
        Some(&packages),
    );
    assert!(discovery.is_complete());
    assert_eq!(discovery.bucket_a.len(), 1);
    assert_eq!(discovery.bucket_a[0].reference, PullRequestRef::Obs(1));
    assert_eq!(discovery.bucket_b.len(), 1);
    assert_eq!(discovery.bucket_b[0].reference, PullRequestRef::Obs(2));
    assert!(discovery.unknown_items.is_empty());
    // The counterfactual: unscoped with a row cap of 2, the
    // leg truncates at the third row.
    let unscoped = reviewer_discovery(&source, &source, "carol", 2, 10);
    assert!(!unscoped.is_complete());
    assert!(matches!(
        unscoped.obs_leg,
        LegOutcome::Truncated { shown: 2 }
    ));
}

#[test]
fn obs_and_gitea_legs_search_only_the_acting_users_review_queue() {
    // The legs list the acting user's review queue, not the
    // instance-wide open set: each search carries `reviewer`
    // with the leg's identity, so the server returns only open
    // requests with a review addressed to that login.
    let source = FakeSource::new(vec![summary(
        PullRequestRef::Obs(1),
        "bob",
        PullRequestStatus::Open,
    )]);
    let mut lookups = 0usize;
    let _discovery = reviewer_discovery_split(
        &source,
        &source,
        &source,
        Some("carol"),
        Some("carol"),
        0,
        10,
        &mut lookups,
        None,
    );
    let searches = source.searches();
    assert_eq!(searches.len(), 2);
    assert_eq!(searches[0].0.backend, Some(PullRequestBackend::Obs));
    assert_eq!(searches[0].0.reviewer.as_deref(), Some("carol"));
    assert_eq!(searches[1].0.backend, Some(PullRequestBackend::Gitea));
    assert_eq!(searches[1].0.reviewer.as_deref(), Some("carol"));
}

#[test]
fn obs_leg_search_carries_the_users_groups() {
    // The OBS leg search carries the user's groups
    // alongside the login, so the server returns
    // group-reviewed rows too; the Gitea leg carries
    // no groups.
    let mut source = FakeSource::new(vec![summary(
        PullRequestRef::Obs(1),
        "bob",
        PullRequestStatus::Open,
    )]);
    source = source.with_group_list(vec!["reviewers".to_string()]);
    source = source.with_group_members("reviewers", Ok(vec!["carol".to_string()]));
    let mut lookups = 0usize;
    let _discovery = reviewer_discovery_split(
        &source,
        &source,
        &source,
        Some("carol"),
        Some("carol"),
        0,
        10,
        &mut lookups,
        None,
    );
    let searches = source.searches();
    assert_eq!(searches.len(), 2);
    assert_eq!(searches[0].0.backend, Some(PullRequestBackend::Obs));
    assert_eq!(searches[0].0.reviewer.as_deref(), Some("carol"));
    assert_eq!(searches[0].1, vec!["reviewers".to_string()]);
    assert_eq!(searches[1].0.backend, Some(PullRequestBackend::Gitea));
    assert_eq!(searches[1].0.reviewer.as_deref(), Some("carol"));
    assert!(searches[1].1.is_empty());
}

#[test]
fn leg_without_identity_lists_unfiltered_and_reads_unknown() {
    // A leg with no identity cannot scope its search: it lists
    // unfiltered and reads UNKNOWN on the missing identity,
    // never "nothing pending".
    let source = FakeSource::new(vec![]);
    let mut lookups = 0usize;
    let discovery = reviewer_discovery_split(
        &source,
        &source,
        &source,
        None,
        Some("carol"),
        0,
        10,
        &mut lookups,
        None,
    );
    let searches = source.searches();
    assert_eq!(searches.len(), 2);
    assert!(searches[0].0.reviewer.is_none());
    assert!(matches!(discovery.obs_leg, LegOutcome::Unknown(_)));
    assert_eq!(searches[1].0.reviewer.as_deref(), Some("carol"));
    assert_eq!(discovery.gitea_leg, LegOutcome::Known);
}

#[test]
fn leg_outcome_round_trips_through_its_stored_string() {
    for outcome in [
        LegOutcome::Known,
        LegOutcome::Unknown("no acting identity".to_string()),
        LegOutcome::Truncated { shown: 50 },
    ] {
        let stored = serde_json::to_string(&outcome).unwrap();
        let back: LegOutcome = serde_json::from_str(&stored).unwrap();
        assert_eq!(back, outcome);
    }
    assert_eq!(LegOutcome::Known.to_string(), "known");
    assert_eq!(
        LegOutcome::Unknown("x".to_string()).to_string(),
        "unknown: x"
    );
    assert_eq!(
        LegOutcome::Truncated { shown: 3 }.to_string(),
        "truncated: 3"
    );
}

#[test]
fn leg_outcome_from_str_fails_closed_on_garbage() {
    // A string the writer never produces is an error to the
    // parser, and reads as UNKNOWN — never Known — to a
    // stored-record reader: a corrupt or newer record fails
    // closed.
    assert!("bogus".parse::<LegOutcome>().is_err());
    assert!("truncated: abc".parse::<LegOutcome>().is_err());
    assert!("".parse::<LegOutcome>().is_err());
    let back: LegOutcome = serde_json::from_str(r#""bogus""#).unwrap();
    assert_eq!(back, LegOutcome::Unknown("bogus".to_string()));
    let back: LegOutcome = serde_json::from_str(r#""truncated: abc""#).unwrap();
    assert_eq!(back, LegOutcome::Unknown("truncated: abc".to_string()));
}

#[test]
fn scoped_discovery_cap_prefers_summary_in_scope_rows() {
    // The cap-before-scope stall: on a busy instance the leg
    // truncated at the cap before scope filtering, so an
    // in-scope row listed after out-of-scope rows was dropped
    // every run and stalled behind skips. Scope is now a
    // pre-filter hint for the cap — in-scope-by-summary rows
    // sort first (stable), so the cap drops the out-of-scope
    // row instead. The detail target still decides scope.
    let mut source = FakeSource::new(vec![]);
    let mut bar = summary(PullRequestRef::Obs(3), "dave", PullRequestStatus::Open);
    bar.target.repository = "devel:bar/bar".to_string();
    let foo_a = summary(PullRequestRef::Obs(1), "alice", PullRequestStatus::Open);
    let foo_b = summary(PullRequestRef::Obs(2), "bob", PullRequestStatus::Open);
    source = source.with_search(PullRequestBackend::Obs, Ok(vec![bar, foo_a, foo_b]));
    source = source.with_show(
        "obs:1",
        Ok(pull_request(PullRequestRef::Obs(1), "alice", vec![], None)),
    );
    source = source.with_show(
        "obs:2",
        Ok(pull_request(
            PullRequestRef::Obs(2),
            "bob",
            vec![opinion("user carol", None, None)],
            None,
        )),
    );
    let mut bar_detail = pull_request(PullRequestRef::Obs(3), "dave", vec![], None);
    bar_detail.target.repository = "devel:bar/bar".to_string();
    source = source.with_show("obs:3", Ok(bar_detail));
    source = source.with_maintainers(
        "devel:foo",
        "foo",
        Ok(vec![NamedRole {
            name: "carol".to_string(),
            role: "maintainer".to_string(),
            email: None,
            realname: None,
        }]),
    );
    let packages: BTreeSet<String> = ["foo".to_string()].into_iter().collect();
    let mut lookups = 0usize;
    let discovery = reviewer_discovery_split(
        &source,
        &source,
        &source,
        Some("carol"),
        Some("carol"),
        2,
        10,
        &mut lookups,
        Some(&packages),
    );
    // The out-of-scope bar row was dropped, so the leg reads
    // Truncated: a dropped tail row is unproven, its summary
    // may predate a retarget into scope, so the leg cannot
    // read Known over it.
    assert_eq!(discovery.obs_leg, LegOutcome::Truncated { shown: 2 });
    assert!(!discovery.is_complete());
    assert!(discovery.check_complete().is_err());
    assert_eq!(discovery.bucket_a.len(), 1);
    assert_eq!(discovery.bucket_a[0].reference, PullRequestRef::Obs(1));
    assert_eq!(discovery.bucket_b.len(), 1);
    assert_eq!(discovery.bucket_b[0].reference, PullRequestRef::Obs(2));
    assert!(discovery.unknown_items.is_empty());
}

#[test]
fn scoped_discovery_cap_exempts_summary_in_scope_rows() {
    // The cap-before-scope stall, past the sort: on a busy
    // instance the in-scope rows alone exceed the cap, so the
    // sort cannot save them — the third in-scope row sits past
    // the cap and was dropped every run, stalling behind
    // skips. In-scope-by-summary rows are now exempt from the
    // cap (only the out-of-scope tail counts against it), so
    // the row past the cap is still classified on its fresh
    // detail target. The leg reads Truncated, not Known: the
    // bar row was dropped, and its summary may predate a
    // retarget into scope, so the drop is unproven and the
    // leg cannot read complete over it.
    let mut source = FakeSource::new(vec![]);
    let mut bar = summary(PullRequestRef::Obs(4), "dave", PullRequestStatus::Open);
    bar.target.repository = "devel:bar/bar".to_string();
    let foo_a = summary(PullRequestRef::Obs(1), "alice", PullRequestStatus::Open);
    let foo_b = summary(PullRequestRef::Obs(2), "bob", PullRequestStatus::Open);
    let foo_c = summary(PullRequestRef::Obs(3), "erin", PullRequestStatus::Open);
    source = source.with_search(PullRequestBackend::Obs, Ok(vec![bar, foo_a, foo_b, foo_c]));
    source = source.with_show(
        "obs:1",
        Ok(pull_request(PullRequestRef::Obs(1), "alice", vec![], None)),
    );
    source = source.with_show(
        "obs:2",
        Ok(pull_request(
            PullRequestRef::Obs(2),
            "bob",
            vec![opinion("user carol", None, None)],
            None,
        )),
    );
    source = source.with_show(
        "obs:3",
        Ok(pull_request(PullRequestRef::Obs(3), "erin", vec![], None)),
    );
    let mut bar_detail = pull_request(PullRequestRef::Obs(4), "dave", vec![], None);
    bar_detail.target.repository = "devel:bar/bar".to_string();
    source = source.with_show("obs:4", Ok(bar_detail));
    source = source.with_maintainers(
        "devel:foo",
        "foo",
        Ok(vec![NamedRole {
            name: "carol".to_string(),
            role: "maintainer".to_string(),
            email: None,
            realname: None,
        }]),
    );
    let packages: BTreeSet<String> = ["foo".to_string()].into_iter().collect();
    let mut lookups = 0usize;
    let discovery = reviewer_discovery_split(
        &source,
        &source,
        &source,
        Some("carol"),
        Some("carol"),
        2,
        10,
        &mut lookups,
        Some(&packages),
    );
    assert_eq!(discovery.obs_leg, LegOutcome::Truncated { shown: 3 });
    assert!(!discovery.is_complete());
    assert!(discovery.check_complete().is_err());
    assert_eq!(discovery.bucket_a.len(), 2);
    assert_eq!(discovery.bucket_a[0].reference, PullRequestRef::Obs(1));
    assert_eq!(discovery.bucket_a[1].reference, PullRequestRef::Obs(3));
    assert_eq!(discovery.bucket_b.len(), 1);
    assert_eq!(discovery.bucket_b[0].reference, PullRequestRef::Obs(2));
    assert!(discovery.unknown_items.is_empty());
}

#[test]
fn scoped_discovery_cap_prefers_summary_in_scope_rows_gitea() {
    // Same stall on the Gitea leg: the cap ran before scope
    // filtering there too, so the hint ordering applies to
    // both legs.
    let mut source = FakeSource::new(vec![]);
    let mut bar = summary(
        PullRequestRef::Gitea {
            owner: "openSUSE".to_string(),
            repo: "bar".to_string(),
            number: 3,
        },
        "erin",
        PullRequestStatus::Open,
    );
    bar.target.repository = "devel:bar/bar".to_string();
    let foo_a = summary(
        PullRequestRef::Gitea {
            owner: "openSUSE".to_string(),
            repo: "foo".to_string(),
            number: 1,
        },
        "alice",
        PullRequestStatus::Open,
    );
    let foo_b = summary(
        PullRequestRef::Gitea {
            owner: "openSUSE".to_string(),
            repo: "foo".to_string(),
            number: 2,
        },
        "bob",
        PullRequestStatus::Open,
    );
    source = source.with_search(PullRequestBackend::Gitea, Ok(vec![bar, foo_a, foo_b]));
    source = source.with_show(
        "gitea:openSUSE/foo#1",
        Ok(pull_request(
            PullRequestRef::Gitea {
                owner: "openSUSE".to_string(),
                repo: "foo".to_string(),
                number: 1,
            },
            "alice",
            vec![opinion("dave", None, None)],
            None,
        )),
    );
    source = source.with_show(
        "gitea:openSUSE/foo#2",
        Ok(pull_request(
            PullRequestRef::Gitea {
                owner: "openSUSE".to_string(),
                repo: "foo".to_string(),
                number: 2,
            },
            "bob",
            vec![opinion("dave", None, None)],
            None,
        )),
    );
    let mut bar_detail = pull_request(
        PullRequestRef::Gitea {
            owner: "openSUSE".to_string(),
            repo: "bar".to_string(),
            number: 3,
        },
        "erin",
        vec![],
        None,
    );
    bar_detail.target.repository = "devel:bar/bar".to_string();
    source = source.with_show("gitea:openSUSE/bar#3", Ok(bar_detail));
    let packages: BTreeSet<String> = ["foo".to_string()].into_iter().collect();
    let mut lookups = 0usize;
    let discovery = reviewer_discovery_split(
        &source,
        &source,
        &source,
        Some("carol"),
        Some("dave"),
        2,
        10,
        &mut lookups,
        Some(&packages),
    );
    // The out-of-scope bar row was dropped, so the leg reads
    // Truncated: a dropped tail row is unproven, its summary
    // may predate a retarget into scope, so the leg cannot
    // read Known over it.
    assert_eq!(discovery.gitea_leg, LegOutcome::Truncated { shown: 2 });
    assert!(!discovery.is_complete());
    assert!(discovery.check_complete().is_err());
    assert_eq!(discovery.bucket_c.len(), 2);
    assert!(discovery.unknown_items.is_empty());
}

#[test]
fn scoped_discovery_cap_exempts_summary_in_scope_rows_gitea() {
    // Same exemption on the Gitea leg: three in-scope rows
    // past a cap of two are all classified into bucket C —
    // the third row sits past the cap and must not be dropped.
    let mut source = FakeSource::new(vec![]);
    let mut bar = summary(
        PullRequestRef::Gitea {
            owner: "openSUSE".to_string(),
            repo: "bar".to_string(),
            number: 4,
        },
        "erin",
        PullRequestStatus::Open,
    );
    bar.target.repository = "devel:bar/bar".to_string();
    let foo_a = summary(
        PullRequestRef::Gitea {
            owner: "openSUSE".to_string(),
            repo: "foo".to_string(),
            number: 1,
        },
        "alice",
        PullRequestStatus::Open,
    );
    let foo_b = summary(
        PullRequestRef::Gitea {
            owner: "openSUSE".to_string(),
            repo: "foo".to_string(),
            number: 2,
        },
        "bob",
        PullRequestStatus::Open,
    );
    let foo_c = summary(
        PullRequestRef::Gitea {
            owner: "openSUSE".to_string(),
            repo: "foo".to_string(),
            number: 3,
        },
        "erin",
        PullRequestStatus::Open,
    );
    source = source.with_search(
        PullRequestBackend::Gitea,
        Ok(vec![bar, foo_a, foo_b, foo_c]),
    );
    for (number, author) in [(1, "alice"), (2, "bob"), (3, "erin")] {
        source = source.with_show(
            &format!("gitea:openSUSE/foo#{number}"),
            Ok(pull_request(
                PullRequestRef::Gitea {
                    owner: "openSUSE".to_string(),
                    repo: "foo".to_string(),
                    number,
                },
                author,
                vec![opinion("dave", None, None)],
                None,
            )),
        );
    }
    let mut bar_detail = pull_request(
        PullRequestRef::Gitea {
            owner: "openSUSE".to_string(),
            repo: "bar".to_string(),
            number: 4,
        },
        "erin",
        vec![],
        None,
    );
    bar_detail.target.repository = "devel:bar/bar".to_string();
    source = source.with_show("gitea:openSUSE/bar#4", Ok(bar_detail));
    let packages: BTreeSet<String> = ["foo".to_string()].into_iter().collect();
    let mut lookups = 0usize;
    let discovery = reviewer_discovery_split(
        &source,
        &source,
        &source,
        Some("carol"),
        Some("dave"),
        2,
        10,
        &mut lookups,
        Some(&packages),
    );
    // The out-of-scope bar row was dropped, so the leg reads
    // Truncated: a dropped tail row is unproven, its summary
    // may predate a retarget into scope, so the leg cannot
    // read Known over it.
    assert_eq!(discovery.gitea_leg, LegOutcome::Truncated { shown: 3 });
    assert!(!discovery.is_complete());
    assert!(discovery.check_complete().is_err());
    assert_eq!(discovery.bucket_c.len(), 3);
    assert!(discovery.unknown_items.is_empty());
}

#[test]
fn scoped_discovery_cap_retargeted_tail_row_reads_truncated() {
    // A tail row whose summary target
    // is out of scope but whose detail target retargeted into
    // a queued package, dropped by the cap before any detail
    // fetch. The leg must read Truncated, never Known over a
    // contributor row it never saw.
    let mut source = FakeSource::new(vec![]);
    let mut bar = summary(PullRequestRef::Obs(3), "dave", PullRequestStatus::Open);
    bar.target.repository = "devel:bar/bar".to_string();
    let foo_a = summary(PullRequestRef::Obs(1), "alice", PullRequestStatus::Open);
    let foo_b = summary(PullRequestRef::Obs(2), "bob", PullRequestStatus::Open);
    source = source.with_search(PullRequestBackend::Obs, Ok(vec![bar, foo_a, foo_b]));
    source = source.with_show(
        "obs:1",
        Ok(pull_request(PullRequestRef::Obs(1), "alice", vec![], None)),
    );
    source = source.with_show(
        "obs:2",
        Ok(pull_request(
            PullRequestRef::Obs(2),
            "bob",
            vec![opinion("user carol", None, None)],
            None,
        )),
    );
    // The dropped bar row retargeted into the queued package:
    // had the cap covered it, it would bucket into A.
    let mut bar_detail = pull_request(PullRequestRef::Obs(3), "dave", vec![], None);
    bar_detail.target.repository = "devel:foo/foo".to_string();
    source = source.with_show("obs:3", Ok(bar_detail));
    source = source.with_maintainers(
        "devel:foo",
        "foo",
        Ok(vec![NamedRole {
            name: "carol".to_string(),
            role: "maintainer".to_string(),
            email: None,
            realname: None,
        }]),
    );
    let packages: BTreeSet<String> = ["foo".to_string()].into_iter().collect();
    let mut lookups = 0usize;
    let discovery = reviewer_discovery_split(
        &source,
        &source,
        &source,
        Some("carol"),
        Some("carol"),
        2,
        10,
        &mut lookups,
        Some(&packages),
    );
    // The bar row was dropped by the cap before its detail
    // was read, so the leg cannot prove it out of scope: it
    // reads Truncated, and the gate fails closed on it.
    assert_eq!(discovery.obs_leg, LegOutcome::Truncated { shown: 2 });
    assert!(!discovery.is_complete());
    assert!(discovery.check_complete().is_err());
    // The kept rows still classify: the cap only hides the
    // dropped row, it does not disturb the kept ones.
    assert_eq!(discovery.bucket_a.len(), 1);
    assert_eq!(discovery.bucket_b.len(), 1);
    assert!(discovery.unknown_items.is_empty());
}

#[test]
fn scoped_discovery_keeps_retarget_into_queued_package() {
    // The summary's target predates
    // a retarget into a queued package, so the summary alone
    // would drop the row before any detail fetch. Scope is
    // decided on the detail target, so the row classifies —
    // and the bucketed summary carries the detail target, so
    // the stored package is the queued one, not the stale
    // summary name.
    let mut source = FakeSource::new(vec![]);
    let mut item = summary(PullRequestRef::Obs(13), "alice", PullRequestStatus::Open);
    item.target.repository = "devel:bar/bar".to_string();
    source = source.with_search(PullRequestBackend::Obs, Ok(vec![item]));
    let mut detail = pull_request(PullRequestRef::Obs(13), "alice", vec![], None);
    detail.target.repository = "devel:foo/foo".to_string();
    source = source.with_show("obs:13", Ok(detail));
    source = source.with_maintainers(
        "devel:foo",
        "foo",
        Ok(vec![NamedRole {
            name: "carol".to_string(),
            role: "maintainer".to_string(),
            email: None,
            realname: None,
        }]),
    );
    let packages: BTreeSet<String> = ["foo".to_string()].into_iter().collect();
    let mut lookups = 0usize;
    let discovery = reviewer_discovery_split(
        &source,
        &source,
        &source,
        Some("carol"),
        Some("carol"),
        0,
        10,
        &mut lookups,
        Some(&packages),
    );
    assert!(discovery.is_complete());
    assert_eq!(discovery.bucket_a.len(), 1);
    assert_eq!(discovery.bucket_a[0].reference, PullRequestRef::Obs(13));
    assert_eq!(
        discovery.bucket_a[0].target.repository,
        "devel:foo/foo".to_string()
    );
    assert!(discovery.unknown_items.is_empty());
}

#[test]
fn scoped_discovery_drops_retarget_out_of_queued_package() {
    // The reverse retarget: the summary names a queued package
    // but the detail retargeted out of it. The row is dropped
    // on the fresh detail target — proven irrelevant — not
    // bucketed, and not UNKNOWN: the leg still reads Known.
    let mut source = FakeSource::new(vec![]);
    let item = summary(PullRequestRef::Obs(14), "alice", PullRequestStatus::Open);
    source = source.with_search(PullRequestBackend::Obs, Ok(vec![item]));
    let mut detail = pull_request(PullRequestRef::Obs(14), "alice", vec![], None);
    detail.target.repository = "devel:bar/bar".to_string();
    source = source.with_show("obs:14", Ok(detail));
    let packages: BTreeSet<String> = ["foo".to_string()].into_iter().collect();
    let mut lookups = 0usize;
    let discovery = reviewer_discovery_split(
        &source,
        &source,
        &source,
        Some("carol"),
        Some("carol"),
        0,
        10,
        &mut lookups,
        Some(&packages),
    );
    assert!(discovery.is_complete());
    assert!(discovery.bucket_a.is_empty());
    assert!(discovery.bucket_b.is_empty());
    assert!(discovery.bucket_c.is_empty());
    assert!(discovery.unknown_items.is_empty());
}

#[test]
fn reviewer_own_items_drop_before_the_cap() {
    // A run with many own items must not truncate and fail
    // closed while foreign rows wait: the author filter runs
    // before the row cap, like the scope hint, so the cap
    // covers foreign rows only.
    let mut source = FakeSource::new(vec![]);
    let own_a = summary(PullRequestRef::Obs(21), "carol", PullRequestStatus::Open);
    let own_b = summary(PullRequestRef::Obs(22), "carol", PullRequestStatus::Open);
    let foreign_a = summary(PullRequestRef::Obs(23), "alice", PullRequestStatus::Open);
    let foreign_b = summary(PullRequestRef::Obs(24), "bob", PullRequestStatus::Open);
    source = source.with_search(
        PullRequestBackend::Obs,
        Ok(vec![own_a, own_b, foreign_a, foreign_b]),
    );
    source = source.with_show(
        "obs:23",
        Ok(pull_request(PullRequestRef::Obs(23), "alice", vec![], None)),
    );
    source = source.with_show(
        "obs:24",
        Ok(pull_request(
            PullRequestRef::Obs(24),
            "bob",
            vec![opinion("user carol", None, None)],
            None,
        )),
    );
    source = source.with_maintainers(
        "devel:foo",
        "foo",
        Ok(vec![NamedRole {
            name: "carol".to_string(),
            role: "maintainer".to_string(),
            email: None,
            realname: None,
        }]),
    );
    // Unscoped with a row cap of 2: capping the list first
    // would keep the two own rows and then drop both,
    // leaving nothing classified and the leg Truncated.
    let discovery = reviewer_discovery(&source, &source, "carol", 2, 10);
    assert!(discovery.is_complete());
    assert_eq!(discovery.bucket_a.len(), 1);
    assert_eq!(discovery.bucket_a[0].reference, PullRequestRef::Obs(23));
    assert_eq!(discovery.bucket_b.len(), 1);
    assert_eq!(discovery.bucket_b[0].reference, PullRequestRef::Obs(24));
    assert!(discovery.unknown_items.is_empty());
}

#[test]
fn scoped_discovery_keeps_rows_with_no_parsable_target() {
    // A row whose target names no package cannot be proven
    // irrelevant, so the scope filter keeps it: it classifies
    // (and reads UNKNOWN on its malformed detail target)
    // instead of being silently dropped.
    let mut source = FakeSource::new(vec![]);
    let mut item = summary(PullRequestRef::Obs(11), "alice", PullRequestStatus::Open);
    item.target.repository = "devel:foo".to_string();
    source = source.with_search(PullRequestBackend::Obs, Ok(vec![item]));
    let mut detail = pull_request(PullRequestRef::Obs(11), "alice", vec![], None);
    detail.target.repository = "devel:foo".to_string();
    source = source.with_show("obs:11", Ok(detail));
    let packages: BTreeSet<String> = ["foo".to_string()].into_iter().collect();
    let mut lookups = 0usize;
    let discovery = reviewer_discovery_split(
        &source,
        &source,
        &source,
        Some("carol"),
        Some("carol"),
        0,
        10,
        &mut lookups,
        Some(&packages),
    );
    assert_eq!(discovery.unknown_items.len(), 1);
    assert_eq!(discovery.unknown_items[0].handle, "obs:11");
}

#[test]
fn scoped_discovery_keeps_multi_slash_retargeted_rows() {
    // A detail target with a second slash (`a/b/c`) is not a
    // repository name: the loose last-segment parse read it as
    // package `c` and dropped the row when `c` was not queued
    // (or kept it misattributed to `c` when it was). The strict
    // split keeps it — it reads UNKNOWN in `classify_obs`,
    // never silently dropped on a guessed segment.
    let mut source = FakeSource::new(vec![]);
    let mut item = summary(PullRequestRef::Obs(11), "alice", PullRequestStatus::Open);
    item.target.repository = "a/b/c".to_string();
    source = source.with_search(PullRequestBackend::Obs, Ok(vec![item]));
    let mut detail = pull_request(PullRequestRef::Obs(11), "alice", vec![], None);
    detail.target.repository = "a/b/c".to_string();
    source = source.with_show("obs:11", Ok(detail));
    let packages: BTreeSet<String> = ["foo".to_string()].into_iter().collect();
    let mut lookups = 0usize;
    let discovery = reviewer_discovery_split(
        &source,
        &source,
        &source,
        Some("carol"),
        Some("carol"),
        0,
        10,
        &mut lookups,
        Some(&packages),
    );
    assert_eq!(discovery.unknown_items.len(), 1);
    assert_eq!(discovery.unknown_items[0].handle, "obs:11");
    assert!(
        discovery.unknown_items[0]
            .reason
            .contains("not project/package")
    );
}

#[test]
fn reviewer_malformed_target_repository_reads_unknown() {
    // The target comes from the fetched detail, not the
    // summary: a malformed detail target reads UNKNOWN even
    // when the summary's target is well-formed.
    let mut source = FakeSource::new(vec![]);
    let item = summary(PullRequestRef::Obs(11), "alice", PullRequestStatus::Open);
    source = source.with_search(PullRequestBackend::Obs, Ok(vec![item]));
    let mut detail = pull_request(PullRequestRef::Obs(11), "alice", vec![], None);
    detail.target.repository = "devel:foo".to_string();
    source = source.with_show("obs:11", Ok(detail));
    let discovery = reviewer_discovery(&source, &source, "carol", 0, 10);
    assert!(discovery.bucket_a.is_empty());
    assert_eq!(discovery.unknown_items.len(), 1);
    assert_eq!(discovery.unknown_items[0].handle, "obs:11");
    assert!(
        discovery.unknown_items[0]
            .reason
            .contains("not project/package")
    );
}

#[test]
fn reviewer_bucket_a_uses_the_detail_target() {
    // The summary's target predates a retarget: bucket A
    // follows the detail's target, not the summary's.
    let mut source = FakeSource::new(vec![]);
    let obs = summary(PullRequestRef::Obs(12), "alice", PullRequestStatus::Open);
    source = source.with_search(PullRequestBackend::Obs, Ok(vec![obs]));
    let mut detail = pull_request(PullRequestRef::Obs(12), "alice", vec![], None);
    detail.target.repository = "devel:bar/bar".to_string();
    source = source.with_show("obs:12", Ok(detail));
    source = source.with_maintainers(
        "devel:bar",
        "bar",
        Ok(vec![NamedRole {
            name: "carol".to_string(),
            role: "maintainer".to_string(),
            email: None,
            realname: None,
        }]),
    );
    let discovery = reviewer_discovery(&source, &source, "carol", 0, 10);
    assert_eq!(discovery.bucket_a.len(), 1);
    assert_eq!(discovery.bucket_a[0].reference, PullRequestRef::Obs(12));
    assert!(discovery.unknown_items.is_empty());
}

#[test]
fn reviewer_multi_action_later_queued_action_buckets() {
    // The detail target is only the first action's: a
    // multi-action request targeting an unqueued package
    // first and a queued one later buckets on the later
    // action, stored package naming it.
    let mut source = FakeSource::new(vec![]);
    let mut item = summary(PullRequestRef::Obs(12), "alice", PullRequestStatus::Open);
    item.target.repository = "devel:gcc/gcc".to_string();
    item.action_count = 2;
    source = source.with_search(PullRequestBackend::Obs, Ok(vec![item]));
    let mut detail = pull_request(PullRequestRef::Obs(12), "alice", vec![], None);
    detail.target.repository = "devel:gcc/gcc".to_string();
    detail.action_count = 2;
    source = source.with_show("obs:12", Ok(detail));
    let xml = r#"<request creator="alice" id="12">
  <action type="submit">
<source package="gcc" project="home:alice" rev="5" />
<target package="gcc" project="devel:gcc" />
  </action>
  <action type="submit">
<source package="foo" project="home:alice" rev="7" />
<target package="foo" project="devel:foo" />
  </action>
  <state name="review" when="2026-11-28T00:00:00" who="alice" />
</request>"#;
    source = source.with_obs_request(
        12,
        Ok(geectl::obs::parse_request(xml).expect("test request XML parses")),
    );
    source = source.with_maintainers(
        "devel:foo",
        "foo",
        Ok(vec![NamedRole {
            name: "carol".to_string(),
            role: "maintainer".to_string(),
            email: None,
            realname: None,
        }]),
    );
    let packages: BTreeSet<String> = ["foo".to_string()].into_iter().collect();
    let mut lookups = 0usize;
    let discovery = reviewer_discovery_split(
        &source,
        &source,
        &source,
        Some("carol"),
        Some("carol"),
        0,
        10,
        &mut lookups,
        Some(&packages),
    );
    assert_eq!(discovery.bucket_a.len(), 1);
    assert_eq!(discovery.bucket_a[0].reference, PullRequestRef::Obs(12));
    assert_eq!(discovery.bucket_a[0].target.repository, "devel:foo/foo");
    assert!(
        discovery.unknown_items.is_empty(),
        "{:?}",
        discovery.unknown_items
    );
}

#[test]
fn reviewer_multi_action_two_queued_targets_bucket_both() {
    // Two queued targets on one request bucket under both
    // packages, or the gate files over the second.
    let mut source = FakeSource::new(vec![]);
    let mut item = summary(PullRequestRef::Obs(12), "alice", PullRequestStatus::Open);
    item.target.repository = "devel:foo/foo".to_string();
    item.action_count = 2;
    source = source.with_search(PullRequestBackend::Obs, Ok(vec![item]));
    let mut detail = pull_request(PullRequestRef::Obs(12), "alice", vec![], None);
    detail.target.repository = "devel:foo/foo".to_string();
    detail.action_count = 2;
    source = source.with_show("obs:12", Ok(detail));
    let xml = r#"<request creator="alice" id="12">
  <action type="submit">
<source package="foo" project="home:alice" rev="5" />
<target package="foo" project="devel:foo" />
  </action>
  <action type="submit">
<source package="bar" project="home:alice" rev="7" />
<target package="bar" project="devel:bar" />
  </action>
  <state name="review" when="2026-11-28T00:00:00" who="alice" />
</request>"#;
    source = source.with_obs_request(
        12,
        Ok(geectl::obs::parse_request(xml).expect("test request XML parses")),
    );
    for (project, package) in [("devel:foo", "foo"), ("devel:bar", "bar")] {
        source = source.with_maintainers(
            project,
            package,
            Ok(vec![NamedRole {
                name: "carol".to_string(),
                role: "maintainer".to_string(),
                email: None,
                realname: None,
            }]),
        );
    }
    let packages: BTreeSet<String> = ["foo".to_string(), "bar".to_string()].into_iter().collect();
    let mut lookups = 0usize;
    let discovery = reviewer_discovery_split(
        &source,
        &source,
        &source,
        Some("carol"),
        Some("carol"),
        0,
        10,
        &mut lookups,
        Some(&packages),
    );
    let targets: Vec<&str> = discovery
        .bucket_a
        .iter()
        .map(|summary| summary.target.repository.as_str())
        .collect();
    assert_eq!(targets, vec!["devel:foo/foo", "devel:bar/bar"]);
    assert!(
        discovery.unknown_items.is_empty(),
        "{:?}",
        discovery.unknown_items
    );
}

#[test]
fn reviewer_split_logins_drop_own_items_per_leg() {
    // Split logins: "carol" on OBS, "dave" on Gitea. Each leg
    // drops its own login's items only — the Gitea leg must
    // keep carol's PR (she is not the Gitea login) and drop
    // dave's own, while the OBS leg drops carol's own item and
    // keeps alice's.
    let mut source = FakeSource::new(vec![]);
    let obs_alice = summary(PullRequestRef::Obs(1), "alice", PullRequestStatus::Open);
    let obs_carol = summary(PullRequestRef::Obs(2), "carol", PullRequestStatus::Open);
    source = source.with_search(
        PullRequestBackend::Obs,
        Ok(vec![obs_alice.clone(), obs_carol.clone()]),
    );
    source = source.with_show(
        "obs:1",
        Ok(pull_request(PullRequestRef::Obs(1), "alice", vec![], None)),
    );
    let gitea_carol = summary(
        PullRequestRef::Gitea {
            owner: "openSUSE".to_string(),
            repo: "foo".to_string(),
            number: 1,
        },
        "carol",
        PullRequestStatus::Open,
    );
    let gitea_dave = summary(
        PullRequestRef::Gitea {
            owner: "openSUSE".to_string(),
            repo: "foo".to_string(),
            number: 2,
        },
        "dave",
        PullRequestStatus::Open,
    );
    source = source.with_search(
        PullRequestBackend::Gitea,
        Ok(vec![gitea_carol.clone(), gitea_dave.clone()]),
    );
    source = source.with_show(
        "gitea:openSUSE/foo#1",
        Ok(pull_request(
            gitea_carol.reference.clone(),
            "carol",
            vec![opinion("dave", None, None)],
            None,
        )),
    );
    source = source.with_maintainers(
        "devel:foo",
        "foo",
        Ok(vec![NamedRole {
            name: "carol".to_string(),
            role: "maintainer".to_string(),
            email: None,
            realname: None,
        }]),
    );
    let mut lookups = 0usize;
    let discovery = reviewer_discovery_split(
        &source,
        &source,
        &source,
        Some("carol"),
        Some("dave"),
        0,
        10,
        &mut lookups,
        None,
    );
    assert!(discovery.is_complete());
    assert_eq!(discovery.user, "carol");
    // OBS leg: alice's item buckets (carol maintains the
    // target); carol's own item is dropped.
    assert_eq!(discovery.bucket_a.len(), 1);
    assert_eq!(discovery.bucket_a[0].reference, PullRequestRef::Obs(1));
    // Gitea leg: carol's PR is asked of dave, so it buckets;
    // dave's own PR is dropped.
    assert_eq!(discovery.bucket_c.len(), 1);
    assert_eq!(
        discovery.bucket_c[0].reference,
        PullRequestRef::Gitea {
            owner: "openSUSE".to_string(),
            repo: "foo".to_string(),
            number: 1,
        }
    );
    assert!(discovery.unknown_items.is_empty());
    // The counterfactual: one login for both legs drops carol's
    // Gitea PR as "own" (the OBS login) and keeps nobody's —
    // the Gitea leg reads empty instead of carol's PR.
    let single = reviewer_discovery(&source, &source, "carol", 0, 10);
    assert_eq!(single.bucket_a.len(), 1);
    assert!(single.bucket_c.is_empty());
}

#[test]
fn in_scope_strict_forge_keeps_unparsable_targets() {
    // A multi-slash target names no package under the strict
    // split, so it is kept, never dropped on a guessed
    // segment — `classify_obs` reads it UNKNOWN.
    let packages: BTreeSet<String> = ["project".to_string()].into_iter().collect();
    let scope = QueuedPackageMembership::prepare(ForgeKind::Obs, &packages);
    assert!(in_scope("group/sub/project", Some(&scope)));
    assert!(in_scope("group/sub/other", Some(&scope)));
    // A two-segment target reads the package.
    assert!(in_scope("owner/project", Some(&scope)));
    assert!(!in_scope("owner/repo", Some(&scope)));
    // A target naming no package is kept, never dropped.
    assert!(in_scope("", Some(&scope)));
    assert!(in_scope("devel:foo", Some(&scope)));
    assert!(in_scope("group//project", Some(&scope)));
    // Unscoped keeps every row.
    assert!(in_scope("group/sub/other", None));
}

#[test]
fn in_scope_gitlab_matches_on_the_last_segment() {
    // A nested GitLab path matches on its project, never
    // bypasses the filter as an unparsable target.
    let packages: BTreeSet<String> = ["project".to_string()].into_iter().collect();
    let scope = QueuedPackageMembership::prepare(ForgeKind::GitLab, &packages);
    assert!(in_scope("group/sub/project", Some(&scope)));
    assert!(!in_scope("group/sub/other", Some(&scope)));
    // A two-segment target reads the same as the strict split.
    assert!(in_scope("owner/project", Some(&scope)));
    assert!(!in_scope("owner/repo", Some(&scope)));
    // A target naming no package is kept, never dropped.
    assert!(in_scope("", Some(&scope)));
    assert!(in_scope("devel:foo", Some(&scope)));
    assert!(in_scope("group//project", Some(&scope)));
    // Unscoped keeps every row.
    assert!(in_scope("group/sub/other", None));
}

#[test]
fn in_scope_folds_package_on_folding_forges_only() {
    let packages: BTreeSet<String> = ["foo".to_string()].into_iter().collect();
    let gitea = QueuedPackageMembership::prepare(ForgeKind::Gitea, &packages);
    let github = QueuedPackageMembership::prepare(ForgeKind::GitHub, &packages);
    let gitlab = QueuedPackageMembership::prepare(ForgeKind::GitLab, &packages);
    let obs = QueuedPackageMembership::prepare(ForgeKind::Obs, &packages);
    assert!(in_scope("openSUSE/Foo", Some(&gitea)));
    assert!(in_scope("owner/FOO", Some(&github)));
    assert!(in_scope("group/sub/Foo", Some(&gitlab)));
    assert!(!in_scope("devel:bar/Foo", Some(&obs)));
    assert!(!in_scope("openSUSE/bar", Some(&gitea)));
}

#[test]
fn reviewer_discovery_keeps_user_and_group_identities_distinct() {
    let mut source = FakeSource::new(vec![])
        .with_group_list(vec!["team".to_string(), "carol".to_string()])
        .with_group_members("team", Ok(vec!["carol".to_string()]))
        .with_group_members("carol", Ok(vec!["dave".to_string()]));
    let mut rows = Vec::new();
    for (id, ask, group) in [
        (1, "user carol", None),
        (2, "group team", Some("team")),
        (3, "user team", None),
        (4, "group carol", Some("carol")),
    ] {
        let reference = PullRequestRef::Obs(id);
        rows.push(summary(reference.clone(), "alice", PullRequestStatus::Open));
        source = source.with_show(
            &format!("obs:{id}"),
            Ok(pull_request(
                reference,
                "alice",
                vec![opinion(ask, group, None)],
                None,
            )),
        );
    }
    source = source.with_search(PullRequestBackend::Obs, Ok(rows));
    let discovery = reviewer_discovery(&source, &source, "carol", 0, 10);
    assert!(discovery.is_complete());
    assert_eq!(discovery.bucket_b.len(), 2);
    for id in [1, 2] {
        assert!(
            discovery
                .bucket_b
                .iter()
                .any(|item| item.reference == PullRequestRef::Obs(id))
        );
    }
    let searches = source.searches();
    let (query, groups) = &searches[0];
    assert_eq!(query.reviewer.as_deref(), Some("carol"));
    assert_eq!(groups, &["team"]);
    assert_eq!(source.group_list_calls(), 1);
    assert_eq!(source.group_members_calls(), 2);
}

#[test]
fn reviewer_by_group_buckets_when_member() {
    // A by_group ask naming a group the user belongs to
    // buckets the item: the leg carries the user's groups
    // in the search and the classifier matches them.
    let mut source = FakeSource::new(vec![]);
    source = source.with_group_list(vec!["reviewers".to_string()]);
    source = source.with_group_members("reviewers", Ok(vec!["carol".to_string()]));
    let obs = summary(PullRequestRef::Obs(7), "alice", PullRequestStatus::Open);
    source = source.with_search(PullRequestBackend::Obs, Ok(vec![obs.clone()]));
    source = source.with_show(
        "obs:7",
        Ok(pull_request(
            PullRequestRef::Obs(7),
            "alice",
            vec![opinion("group reviewers", Some("reviewers"), None)],
            None,
        )),
    );
    let discovery = reviewer_discovery(&source, &source, "carol", 0, 10);
    assert_eq!(discovery.bucket_b.len(), 1);
    assert_eq!(discovery.bucket_b[0].reference, PullRequestRef::Obs(7));
    assert!(discovery.unknown_items.is_empty());
}

#[test]
fn reviewer_by_group_buckets_when_member_of_second_group() {
    // Membership does not depend on position in the group
    // list: the user belongs to the second group only, and
    // an ask naming that group still buckets the item.
    // `factory-reviewers` sorts first, so a leg that inspects
    // only the first group never sees the membership.
    let mut source = FakeSource::new(vec![]);
    source = source.with_group_list(vec![
        "factory-reviewers".to_string(),
        "reviewers".to_string(),
    ]);
    source = source.with_group_members("factory-reviewers", Ok(vec!["dave".to_string()]));
    source = source.with_group_members("reviewers", Ok(vec!["carol".to_string()]));
    let obs = summary(PullRequestRef::Obs(7), "alice", PullRequestStatus::Open);
    source = source.with_search(PullRequestBackend::Obs, Ok(vec![obs.clone()]));
    source = source.with_show(
        "obs:7",
        Ok(pull_request(
            PullRequestRef::Obs(7),
            "alice",
            vec![opinion("group reviewers", Some("reviewers"), None)],
            None,
        )),
    );
    let discovery = reviewer_discovery(&source, &source, "carol", 0, 10);
    assert_eq!(discovery.bucket_b.len(), 1);
    assert_eq!(discovery.bucket_b[0].reference, PullRequestRef::Obs(7));
    assert!(discovery.unknown_items.is_empty());
}

#[test]
fn reviewer_by_group_ignored_when_not_member() {
    // A by_group ask naming a group the user does not
    // belong to buckets nowhere and reads nothing UNKNOWN.
    let mut source = FakeSource::new(vec![]);
    source = source.with_group_list(vec!["reviewers".to_string()]);
    source = source.with_group_members("reviewers", Ok(vec!["dave".to_string()]));
    let obs = summary(PullRequestRef::Obs(7), "alice", PullRequestStatus::Open);
    source = source.with_search(PullRequestBackend::Obs, Ok(vec![obs.clone()]));
    source = source.with_show(
        "obs:7",
        Ok(pull_request(
            PullRequestRef::Obs(7),
            "alice",
            vec![opinion("group reviewers", Some("reviewers"), None)],
            None,
        )),
    );
    let discovery = reviewer_discovery(&source, &source, "carol", 0, 10);
    assert!(discovery.bucket_b.is_empty());
    assert!(discovery.unknown_items.is_empty());
}

#[test]
fn reviewer_multi_target_group_part_buckets_when_member() {
    // One ask can name several targets: the group part
    // buckets the item when the user belongs to the group,
    // even though the user part names someone else.
    let mut source = FakeSource::new(vec![]);
    source = source.with_group_list(vec!["reviewers".to_string()]);
    source = source.with_group_members("reviewers", Ok(vec!["carol".to_string()]));
    let obs = summary(PullRequestRef::Obs(23), "alice", PullRequestStatus::Open);
    source = source.with_search(PullRequestBackend::Obs, Ok(vec![obs.clone()]));
    source = source.with_show(
        "obs:23",
        Ok(pull_request(
            PullRequestRef::Obs(23),
            "alice",
            vec![opinion(
                "user alice, group reviewers",
                Some("reviewers"),
                None,
            )],
            None,
        )),
    );
    let discovery = reviewer_discovery(&source, &source, "carol", 0, 10);
    assert_eq!(discovery.bucket_b.len(), 1);
    assert_eq!(discovery.bucket_b[0].reference, PullRequestRef::Obs(23));
    assert!(discovery.unknown_items.is_empty());
}

#[test]
fn reviewer_unrecognized_target_part_reads_unknown() {
    // A `describe()` part that is none of `user `/`group `/
    // `project ` — a future `ReviewTarget` variant, say — reads
    // UNKNOWN, never silently `No`.
    let mut source = FakeSource::new(vec![]);
    let obs = summary(PullRequestRef::Obs(31), "alice", PullRequestStatus::Open);
    source = source.with_search(PullRequestBackend::Obs, Ok(vec![obs.clone()]));
    source = source.with_show(
        "obs:31",
        Ok(pull_request(
            PullRequestRef::Obs(31),
            "alice",
            vec![opinion("team reviewers", None, None)],
            None,
        )),
    );
    let discovery = reviewer_discovery(&source, &source, "carol", 0, 10);
    assert!(discovery.bucket_b.is_empty());
    assert_eq!(discovery.unknown_items.len(), 1);
    assert_eq!(discovery.unknown_items[0].handle, "obs:31");
    assert!(
        discovery.unknown_items[0]
            .reason
            .contains("unrecognized review target part")
    );
}

#[test]
fn reviewer_multi_target_describe_evaluates_every_part() {
    // `ReviewTarget::describe` joins the parts present with ", ",
    // so one ask can name several targets: each part is evaluated.
    let maintainers = vec![NamedRole {
        name: "carol".to_string(),
        role: "maintainer".to_string(),
        email: None,
        realname: None,
    }];
    // The user named directly, by the user part.
    let mut source = FakeSource::new(vec![]);
    let obs = summary(PullRequestRef::Obs(21), "alice", PullRequestStatus::Open);
    source = source.with_search(PullRequestBackend::Obs, Ok(vec![obs.clone()]));
    source = source.with_show(
        "obs:21",
        Ok(pull_request(
            PullRequestRef::Obs(21),
            "alice",
            vec![opinion(
                "user carol, project devel:foo/package foo",
                None,
                None,
            )],
            None,
        )),
    );
    let discovery = reviewer_discovery(&source, &source, "carol", 0, 10);
    assert_eq!(discovery.bucket_b.len(), 1);
    // The user named only by the project part.
    let mut source = FakeSource::new(vec![]);
    let obs = summary(PullRequestRef::Obs(22), "alice", PullRequestStatus::Open);
    source = source.with_search(PullRequestBackend::Obs, Ok(vec![obs.clone()]));
    source = source.with_show(
        "obs:22",
        Ok(pull_request(
            PullRequestRef::Obs(22),
            "alice",
            vec![opinion(
                "user alice, project devel:foo/package foo",
                None,
                None,
            )],
            None,
        )),
    );
    source = source.with_maintainers("devel:foo", "foo", Ok(maintainers.clone()));
    let discovery = reviewer_discovery(&source, &source, "carol", 0, 10);
    assert_eq!(discovery.bucket_b.len(), 1);
    // A group part is skipped, the project part still matches.
    let mut source = FakeSource::new(vec![]);
    let obs = summary(PullRequestRef::Obs(23), "alice", PullRequestStatus::Open);
    source = source.with_search(PullRequestBackend::Obs, Ok(vec![obs.clone()]));
    source = source.with_show(
        "obs:23",
        Ok(pull_request(
            PullRequestRef::Obs(23),
            "alice",
            vec![opinion(
                "group reviewers, project devel:foo/package foo",
                Some("reviewers"),
                None,
            )],
            None,
        )),
    );
    source = source.with_maintainers("devel:foo", "foo", Ok(maintainers));
    let discovery = reviewer_discovery(&source, &source, "carol", 0, 10);
    assert_eq!(discovery.bucket_b.len(), 1);
}

#[test]
fn reviewer_obs_bucket_b_auth_rejection_stops_ask_loop() {
    // One row, two package asks: the first maintainer read
    // rejects the credential, so the second ask must not
    // present it again within the row.
    let _ = crate::error::take_auth_rejection();
    let mut source = FakeSource::new(vec![]);
    let obs_b = summary(PullRequestRef::Obs(2), "bob", PullRequestStatus::Open);
    source = source.with_search(PullRequestBackend::Obs, Ok(vec![obs_b.clone()]));
    source = source.with_show(
        "obs:2",
        Ok(pull_request(
            PullRequestRef::Obs(2),
            "bob",
            vec![opinion(
                "project devel:foo/package foo, project devel:bar/package bar",
                None,
                None,
            )],
            None,
        )),
    );
    source = source.with_maintainers(
        "devel:foo",
        "foo",
        Err(GeectlError::new(ErrorKind::AuthFailed, "unauthorized")),
    );
    source = source.with_maintainers(
        "devel:bar",
        "bar",
        Ok(vec![NamedRole {
            name: "carol".to_string(),
            role: "maintainer".to_string(),
            email: Some("carol@example.com".to_string()),
            realname: None,
        }]),
    );
    let discovery = reviewer_discovery(&source, &source, "carol", 0, 10);
    assert_eq!(
        source.maintainers_calls(),
        1,
        "second ask presented after rejection"
    );
    assert!(discovery.bucket_b.is_empty());
    assert_eq!(discovery.unknown_items.len(), 1);
    assert!(crate::error::take_auth_rejection().is_some());
}

#[test]
fn reviewer_gitea_team_auth_rejection_stops_ask_loop() {
    let _ = crate::error::take_auth_rejection();
    let mut source = FakeSource::new(vec![]);
    let pr = summary(
        PullRequestRef::Gitea {
            owner: "openSUSE".to_string(),
            repo: "foo".to_string(),
            number: 1,
        },
        "alice",
        PullRequestStatus::Open,
    );
    source = source.with_search(PullRequestBackend::Gitea, Ok(vec![pr.clone()]));
    source = source.with_show(
        "gitea:openSUSE/foo#1",
        Ok(pull_request(
            pr.reference.clone(),
            "alice",
            vec![
                opinion("@team-a", None, Some(11)),
                opinion("@team-b", None, Some(22)),
            ],
            None,
        )),
    );
    source = source.with_team_member(
        11,
        "carol",
        Err(GeectlError::new(ErrorKind::AuthFailed, "unauthorized")),
    );
    source = source.with_team_members(22, vec!["carol".to_string()]);
    let discovery = reviewer_discovery(&source, &source, "carol", 0, 10);
    assert_eq!(
        source.team_member_calls(),
        1,
        "second team presented after rejection"
    );
    assert!(discovery.bucket_c.is_empty());
    assert_eq!(discovery.unknown_items.len(), 1);
    assert!(crate::error::take_auth_rejection().is_some());
}

#[test]
fn reviewer_gitea_team_reverified_per_pr() {
    let mut source = FakeSource::new(vec![]);
    let pr_member = summary(
        PullRequestRef::Gitea {
            owner: "openSUSE".to_string(),
            repo: "foo".to_string(),
            number: 1,
        },
        "alice",
        PullRequestStatus::Open,
    );
    let pr_other = summary(
        PullRequestRef::Gitea {
            owner: "openSUSE".to_string(),
            repo: "foo".to_string(),
            number: 2,
        },
        "alice",
        PullRequestStatus::Open,
    );
    source = source.with_search(
        PullRequestBackend::Gitea,
        Ok(vec![pr_member.clone(), pr_other.clone()]),
    );
    source = source.with_show(
        "gitea:openSUSE/foo#1",
        Ok(pull_request(
            pr_member.reference.clone(),
            "alice",
            vec![opinion("@team-a", None, Some(11))],
            None,
        )),
    );
    source = source.with_show(
        "gitea:openSUSE/foo#2",
        Ok(pull_request(
            pr_other.reference.clone(),
            "alice",
            vec![opinion("@team-b", None, Some(22))],
            None,
        )),
    );
    source = source.with_team_members(11, vec!["carol".to_string()]);
    source = source.with_team_members(22, vec!["dave".to_string()]);
    let discovery = reviewer_discovery(&source, &source, "carol", 0, 10);
    assert_eq!(discovery.bucket_c.len(), 1);
    assert_eq!(
        discovery.bucket_c[0].reference,
        PullRequestRef::Gitea {
            owner: "openSUSE".to_string(),
            repo: "foo".to_string(),
            number: 1,
        }
    );
}

#[test]
fn reviewer_gitea_unverifiable_ask_does_not_abort_the_scan() {
    // Like the OBS leg, every ask is evaluated: an
    // unverifiable team ask never aborts the scan — a later ask
    // may still name the user, and only a full pass with no
    // match reads UNKNOWN.
    let mut source = FakeSource::new(vec![]);
    let pr_user = summary(
        PullRequestRef::Gitea {
            owner: "openSUSE".to_string(),
            repo: "foo".to_string(),
            number: 1,
        },
        "alice",
        PullRequestStatus::Open,
    );
    let pr_unknown = summary(
        PullRequestRef::Gitea {
            owner: "openSUSE".to_string(),
            repo: "foo".to_string(),
            number: 2,
        },
        "alice",
        PullRequestStatus::Open,
    );
    source = source.with_search(
        PullRequestBackend::Gitea,
        Ok(vec![pr_user.clone(), pr_unknown.clone()]),
    );
    source = source.with_show(
        "gitea:openSUSE/foo#1",
        Ok(pull_request(
            pr_user.reference.clone(),
            "alice",
            vec![opinion("@team-a", None, None), opinion("carol", None, None)],
            None,
        )),
    );
    source = source.with_show(
        "gitea:openSUSE/foo#2",
        Ok(pull_request(
            pr_unknown.reference.clone(),
            "alice",
            vec![
                opinion("@team-b", None, None),
                opinion("@team-c", None, Some(33)),
            ],
            None,
        )),
    );
    source = source.with_team_members(33, vec!["dave".to_string()]);
    let discovery = reviewer_discovery(&source, &source, "carol", 0, 10);
    assert_eq!(discovery.bucket_c.len(), 1);
    assert_eq!(
        discovery.bucket_c[0].reference,
        PullRequestRef::Gitea {
            owner: "openSUSE".to_string(),
            repo: "foo".to_string(),
            number: 1,
        }
    );
    assert_eq!(discovery.unknown_items.len(), 1);
    assert_eq!(discovery.unknown_items[0].handle, "gitea:openSUSE/foo#2");
}

#[test]
fn reviewer_gitea_multi_team_row_records_the_first_unknown_reason() {
    // Two unverifiable team asks on one row record the first
    // team's reason, not the last: the recorded reason names
    // the first ask the run could not verify.
    let mut source = FakeSource::new(vec![]);
    let pr = summary(
        PullRequestRef::Gitea {
            owner: "openSUSE".to_string(),
            repo: "foo".to_string(),
            number: 1,
        },
        "alice",
        PullRequestStatus::Open,
    );
    source = source.with_search(PullRequestBackend::Gitea, Ok(vec![pr.clone()]));
    source = source.with_show(
        "gitea:openSUSE/foo#1",
        Ok(pull_request(
            pr.reference.clone(),
            "alice",
            vec![
                opinion("@team-a", None, None),
                opinion("@team-b", None, None),
            ],
            None,
        )),
    );
    let discovery = reviewer_discovery(&source, &source, "carol", 0, 10);
    assert!(discovery.bucket_c.is_empty());
    assert_eq!(discovery.unknown_items.len(), 1);
    assert_eq!(
        discovery.unknown_items[0].reason,
        "team review @team-a carries no team id: membership cannot be verified"
    );
}

#[test]
fn team_membership_cache_reads_once_per_team() {
    let mut source = FakeSource::new(vec![]);
    source = source.with_team_members(11, vec!["carol".to_string()]);
    let cache = TeamMembershipCache::new();
    assert_eq!(cache.cached_team_membership(11, "carol"), None);
    assert!(cache.is_team_member(&source, 11, "carol").unwrap());
    assert!(cache.is_team_member(&source, 11, "carol").unwrap());
    assert!(!cache.is_team_member(&source, 11, "dave").unwrap());
    assert!(!cache.is_team_member(&source, 11, "dave").unwrap());
    assert_eq!(cache.cached_team_membership(11, "carol"), Some(true));
    assert_eq!(cache.cached_team_membership(11, "dave"), Some(false));
    assert_eq!(source.team_member_calls(), 2);
}

#[test]
fn reviewer_gitea_team_ask_reads_membership_once() {
    // The same team ask on two rows reads the membership
    // once: the second row reuses the cached answer and spends
    // no detail-budget lookup on it. With a budget of 3 — two
    // detail fetches plus one membership read — both rows
    // bucket; without the cache the second row's re-read would
    // need a fourth lookup and read UNKNOWN instead.
    let mut source = FakeSource::new(vec![]);
    let pr_one = summary(
        PullRequestRef::Gitea {
            owner: "openSUSE".to_string(),
            repo: "foo".to_string(),
            number: 1,
        },
        "alice",
        PullRequestStatus::Open,
    );
    let pr_two = summary(
        PullRequestRef::Gitea {
            owner: "openSUSE".to_string(),
            repo: "foo".to_string(),
            number: 2,
        },
        "alice",
        PullRequestStatus::Open,
    );
    source = source.with_search(
        PullRequestBackend::Gitea,
        Ok(vec![pr_one.clone(), pr_two.clone()]),
    );
    source = source.with_show(
        "gitea:openSUSE/foo#1",
        Ok(pull_request(
            pr_one.reference.clone(),
            "alice",
            vec![opinion("@team-a", None, Some(11))],
            None,
        )),
    );
    source = source.with_show(
        "gitea:openSUSE/foo#2",
        Ok(pull_request(
            pr_two.reference.clone(),
            "alice",
            vec![opinion("@team-a", None, Some(11))],
            None,
        )),
    );
    source = source.with_team_members(11, vec!["carol".to_string()]);
    let discovery = reviewer_discovery(&source, &source, "carol", 10, 3);
    assert_eq!(discovery.bucket_c.len(), 2);
    assert!(discovery.unknown_items.is_empty());
    assert_eq!(source.team_member_calls(), 1);
}

#[test]
fn reviewer_obs_leg_failure_reads_unknown() {
    let mut source = FakeSource::new(vec![]);
    source = source.with_search(
        PullRequestBackend::Obs,
        Err(geectl_error("connection refused")),
    );
    let discovery = reviewer_discovery(&source, &source, "carol", 0, 10);
    assert!(!discovery.is_complete());
    assert!(matches!(discovery.obs_leg, LegOutcome::Unknown(_)));
    assert!(matches!(discovery.gitea_leg, LegOutcome::Known));
    assert!(discovery.check_complete().is_err());
    assert!(discovery.warnings.iter().any(|w| w.contains("UNKNOWN")));
}

#[test]
fn reviewer_group_resolution_failure_reads_obs_leg_unknown() {
    // The group directory cannot be read: the OBS leg
    // reads UNKNOWN, never a user-only filter that would
    // silently drop group-reviewed rows.
    let mut source = FakeSource::new(vec![]);
    source = source.with_group_list_error(geectl_error("connection refused"));
    let discovery = reviewer_discovery(&source, &source, "carol", 0, 10);
    assert!(!discovery.is_complete());
    assert!(matches!(discovery.obs_leg, LegOutcome::Unknown(_)));
    assert!(matches!(discovery.gitea_leg, LegOutcome::Known));
    assert!(discovery.bucket_b.is_empty());
    assert!(
        discovery
            .warnings
            .iter()
            .any(|w| w.contains("group list read failed"))
    );
}

#[test]
fn reviewer_truncation_warns_loudly() {
    let mut source = FakeSource::new(vec![]);
    let mut obs = Vec::new();
    for id in 1..=3 {
        let item = summary(PullRequestRef::Obs(id), "alice", PullRequestStatus::Open);
        source = source.with_show(
            &format!("obs:{id}"),
            Ok(pull_request(PullRequestRef::Obs(id), "alice", vec![], None)),
        );
        obs.push(item);
    }
    source = source.with_search(PullRequestBackend::Obs, Ok(obs));
    // No maintainer read matches, so no bucket A: the point is
    // the truncation itself.
    let discovery = reviewer_discovery(&source, &source, "carol", 2, 10);
    assert!(matches!(
        discovery.obs_leg,
        LegOutcome::Truncated { shown: 2 }
    ));
    assert!(discovery.warnings.iter().any(|w| w.contains("truncated")));
    assert!(discovery.check_complete().is_err());
}

#[test]
fn reviewer_detail_failure_is_unknown_item_leg_stays_known() {
    let mut source = FakeSource::new(vec![]);
    source = source.with_search(
        PullRequestBackend::Obs,
        Ok(vec![summary(
            PullRequestRef::Obs(9),
            "alice",
            PullRequestStatus::Open,
        )]),
    );
    source = source.with_show_error(geectl_error("timeout"));
    let discovery = reviewer_discovery(&source, &source, "carol", 0, 10);
    assert!(matches!(discovery.obs_leg, LegOutcome::Known));
    assert_eq!(discovery.unknown_items.len(), 1);
    assert_eq!(discovery.unknown_items[0].handle, "obs:9");
    assert!(
        discovery.unknown_items[0]
            .reason
            .contains("detail fetch failed")
    );
}

#[test]
fn reviewer_detail_budget_reached() {
    let mut source = FakeSource::new(vec![]);
    let mut obs = Vec::new();
    for id in 1..=2 {
        obs.push(summary(
            PullRequestRef::Obs(id),
            "alice",
            PullRequestStatus::Open,
        ));
        source = source.with_show(
            &format!("obs:{id}"),
            Ok(pull_request(PullRequestRef::Obs(id), "alice", vec![], None)),
        );
    }
    source = source.with_search(PullRequestBackend::Obs, Ok(obs));
    source = source.with_maintainers("devel:foo", "foo", Ok(vec![]));
    // The first item spends the budget on its show and its
    // maintainer read; the second item's show is over budget.
    let discovery = reviewer_discovery(&source, &source, "carol", 0, 2);
    assert_eq!(discovery.unknown_items.len(), 1);
    assert_eq!(discovery.unknown_items[0].reason, "detail budget reached");
}

#[test]
fn reviewer_maintainer_read_draws_from_the_detail_budget() {
    // The maintainer read is a budgeted forge read, not a free
    // one: with a budget of one the show spends it and the
    // maintainer read is not attempted.
    let mut source = FakeSource::new(vec![]);
    source = source.with_search(
        PullRequestBackend::Obs,
        Ok(vec![summary(
            PullRequestRef::Obs(13),
            "alice",
            PullRequestStatus::Open,
        )]),
    );
    source = source.with_show(
        "obs:13",
        Ok(pull_request(PullRequestRef::Obs(13), "alice", vec![], None)),
    );
    let discovery = reviewer_discovery(&source, &source, "carol", 0, 1);
    assert!(discovery.bucket_a.is_empty());
    assert_eq!(discovery.unknown_items.len(), 1);
    assert_eq!(discovery.unknown_items[0].reason, "detail budget reached");
}

#[test]
fn reviewer_unknown_items_are_not_complete() {
    // Known legs with an unreadable item read as
    // nothing-pending unless completeness requires empty
    // unknowns.
    let mut source = FakeSource::new(vec![]);
    source = source.with_search(
        PullRequestBackend::Obs,
        Ok(vec![summary(
            PullRequestRef::Obs(9),
            "alice",
            PullRequestStatus::Open,
        )]),
    );
    source = source.with_show_error(geectl_error("timeout"));
    let discovery = reviewer_discovery(&source, &source, "carol", 0, 10);
    assert!(matches!(discovery.obs_leg, LegOutcome::Known));
    assert_eq!(discovery.unknown_items.len(), 1);
    assert!(!discovery.is_complete());
    let error = discovery.check_complete().unwrap_err();
    assert!(error.0.contains("unknown item"));
}

#[test]
fn reviewer_leg_at_exactly_the_cap_is_complete() {
    // A leg returning exactly the cap dropped nothing: it is
    // complete, not truncated.
    let mut source = FakeSource::new(vec![]);
    let mut obs = Vec::new();
    for id in 1..=2 {
        obs.push(summary(
            PullRequestRef::Obs(id),
            "alice",
            PullRequestStatus::Open,
        ));
        source = source.with_show(
            &format!("obs:{id}"),
            Ok(pull_request(PullRequestRef::Obs(id), "alice", vec![], None)),
        );
    }
    source = source.with_search(PullRequestBackend::Obs, Ok(obs));
    source = source.with_maintainers("devel:foo", "foo", Ok(vec![]));
    let discovery = reviewer_discovery(&source, &source, "carol", 2, 10);
    assert!(matches!(discovery.obs_leg, LegOutcome::Known));
    assert!(!discovery.warnings.iter().any(|w| w.contains("truncated")));
    assert!(discovery.is_complete());
}

// -- GitHub/GitLab reviewer legs ----------------------------------

fn review_row(
    handle: &str,
    author: &str,
    target: &str,
    status: &str,
    asked_direct: &[&str],
    asked_teams: &[&str],
    assignees: &[&str],
) -> ReviewRow {
    ReviewRow {
        handle: handle.to_string(),
        author: author.to_string(),
        target: target.to_string(),
        reference: handle.to_string(),
        status: status.to_string(),
        asked_direct: asked_direct.iter().map(|login| login.to_string()).collect(),
        asked_teams: asked_teams.iter().map(|team| team.to_string()).collect(),
        assignees: assignees.iter().map(|login| login.to_string()).collect(),
    }
}

fn github_source(http: &FakeHttpClient) -> GitHubSource<'_> {
    GitHubSource::new(
        http,
        "github.com",
        &["geckonia/freshcrab".to_string()],
        Some("tok-secret".to_string()),
    )
}

#[test]
fn leg_row_state_canonicalizes_prefix_case() {
    // A legacy capitalised handle prefix is the same
    // handle, not a malformed row: the prefix is the
    // forge's name, its case is not identity.
    let row = review_row(
        "GitHub:github.com:geckonia/freshcrab#12",
        "alice",
        "geckonia/freshcrab",
        "open",
        &[],
        &[],
        &[],
    );
    assert!(matches!(
        row.leg_row_state(ForgeKind::GitHub),
        LegRowState::Open
    ));
}

fn github_row(
    author: &str,
    asked_direct: &[&str],
    asked_teams: &[&str],
    assignees: &[&str],
) -> ReviewRow {
    review_row(
        "github:github.com:geckonia/freshcrab#12",
        author,
        "geckonia/freshcrab",
        "open",
        asked_direct,
        asked_teams,
        assignees,
    )
}

fn gitlab_row(author: &str, asked_direct: &[&str], assignees: &[&str]) -> ReviewRow {
    review_row(
        "gitlab:gitlab.example.com:42!7",
        author,
        "group/project",
        "opened",
        asked_direct,
        &[],
        assignees,
    )
}

fn classify_github_row(
    source: &GitHubSource,
    row: &ReviewRow,
    max_detail_lookups: usize,
) -> (ReviewerDiscovery, usize) {
    let mut discovery = ReviewerDiscovery::default();
    let mut lookups = 0usize;
    classify_github(
        source,
        "octocat",
        row,
        &mut lookups,
        max_detail_lookups,
        None,
        &mut discovery,
    );
    (discovery, lookups)
}

#[test]
fn review_row_maps_source_item_handles_to_references() {
    let github = SourceItem {
        handle: "github:github.com:geckonia/freshcrab#12".to_string(),
        forge: ForgeKind::GitHub,
        instance: "github.com".to_string(),
        instance_url: String::new(),
        title: "fix the thing".to_string(),
        author: "alice".to_string(),
        kind: crate::sources::ItemKind::Submission,
        status: "open".to_string(),
        target: "geckonia/freshcrab".to_string(),
        assignees: vec!["octocat".to_string()],
        asked_reviewers: vec!["carol".to_string()],
        asked_teams: vec!["reviewers".to_string()],
        head: String::new(),
        review_state: String::new(),
        reviews: Vec::new(),
        review_sha: String::new(),
        check_state: String::new(),
        checks: Vec::new(),
        check_sha: String::new(),
    };
    let row = ReviewRow::from(&github);
    assert_eq!(row.handle, "github:github.com:geckonia/freshcrab#12");
    assert_eq!(row.reference, "github:geckonia/freshcrab#12");
    assert_eq!(row.author, "alice");
    assert_eq!(row.target, "geckonia/freshcrab");
    assert_eq!(row.status, "open");
    assert_eq!(row.assignees, vec!["octocat"]);
    assert_eq!(row.asked_direct, vec!["carol"]);
    assert_eq!(row.asked_teams, vec!["reviewers"]);
    // The GitLab reference keys on the project path, not the
    // numeric project id — including a nested-group path.
    let mut gitlab = github.clone();
    gitlab.handle = "gitlab:gitlab.example.com:42!7".to_string();
    gitlab.forge = ForgeKind::GitLab;
    gitlab.target = "group/subgroup/project".to_string();
    gitlab.status = "opened".to_string();
    let row = ReviewRow::from(&gitlab);
    assert_eq!(row.reference, "gitlab:group/subgroup/project!7");
    assert_eq!(row.status, "opened");
    // A row with no target keeps the handle as its reference:
    // a path-less record would collide with every other
    // path-less one.
    gitlab.target = String::new();
    let row = ReviewRow::from(&gitlab);
    assert_eq!(row.reference, "gitlab:gitlab.example.com:42!7");
}

#[test]
fn classify_github_direct_ask_and_assignee_bucket() {
    let http = FakeHttpClient::new();
    let source = github_source(&http);
    // Asked of the user by exact login.
    let (discovery, lookups) =
        classify_github_row(&source, &github_row("alice", &["octocat"], &[], &[]), 10);
    assert_eq!(discovery.bucket_github.len(), 1);
    assert_eq!(
        discovery.bucket_github[0].handle,
        "github:github.com:geckonia/freshcrab#12"
    );
    assert!(discovery.unknown_items.is_empty());
    // No per-row detail read: the asks ride on the list item.
    assert_eq!(lookups, 0);
    // Assigned to the user by exact login.
    let (discovery, _) =
        classify_github_row(&source, &github_row("alice", &[], &[], &["octocat"]), 10);
    assert_eq!(discovery.bucket_github.len(), 1);
    assert!(discovery.unknown_items.is_empty());
    // Asked of someone else, assigned to someone else: no
    // bucket, no unknown — the item is simply not the user's.
    let (discovery, _) =
        classify_github_row(&source, &github_row("alice", &["carol"], &[], &["bob"]), 10);
    assert!(discovery.bucket_github.is_empty());
    assert!(discovery.unknown_items.is_empty());
}

#[test]
fn classify_github_team_ask_reverified_per_row() {
    let url = "https://api.github.com/orgs/geckonia/teams/reviewers/memberships/octocat";
    // An active member is in.
    let http = FakeHttpClient::new().with(url, r#"{"state": "active"}"#);
    let source = github_source(&http);
    let (discovery, lookups) =
        classify_github_row(&source, &github_row("alice", &[], &["reviewers"], &[]), 10);
    assert_eq!(discovery.bucket_github.len(), 1);
    assert!(discovery.unknown_items.is_empty());
    assert_eq!(lookups, 1);
    // A non-member is out — and reads no unknown item.
    let http = FakeHttpClient::new().with_status(url, 404, "not found");
    let source = github_source(&http);
    let (discovery, _) =
        classify_github_row(&source, &github_row("alice", &[], &["reviewers"], &[]), 10);
    assert!(discovery.bucket_github.is_empty());
    assert!(discovery.unknown_items.is_empty());
    // A pending invitation is not a membership either.
    let http = FakeHttpClient::new().with(url, r#"{"state": "pending"}"#);
    let source = github_source(&http);
    let (discovery, _) =
        classify_github_row(&source, &github_row("alice", &[], &["reviewers"], &[]), 10);
    assert!(discovery.bucket_github.is_empty());
    assert!(discovery.unknown_items.is_empty());
}

#[test]
fn classify_github_team_ask_without_org_is_unknown() {
    // A team ask on a row whose target names no org cannot be
    // verified at all: it reads UNKNOWN, never dropped.
    let http = FakeHttpClient::new();
    let source = github_source(&http);
    let row = review_row(
        "github:github.com:geckonia/freshcrab#12",
        "alice",
        "not-a-target",
        "open",
        &[],
        &["reviewers"],
        &[],
    );
    let (discovery, _) = classify_github_row(&source, &row, 10);
    assert!(discovery.bucket_github.is_empty());
    assert_eq!(discovery.unknown_items.len(), 1);
    assert!(
        discovery.unknown_items[0]
            .reason
            .contains("no resolvable org")
    );
}

#[test]
fn classify_github_multi_team_row_records_the_first_unknown_reason() {
    // Two unverifiable team asks on one row record the first
    // team's reason, not the last.
    let http = FakeHttpClient::new();
    let source = github_source(&http);
    let row = review_row(
        "github:github.com:geckonia/freshcrab#12",
        "alice",
        "not-a-target",
        "open",
        &[],
        &["team-a", "team-b"],
        &[],
    );
    let (discovery, _) = classify_github_row(&source, &row, 10);
    assert!(discovery.bucket_github.is_empty());
    assert_eq!(discovery.unknown_items.len(), 1);
    assert_eq!(
        discovery.unknown_items[0].reason,
        "team review team-a carries no resolvable org: membership cannot be verified"
    );
}

#[test]
fn classify_github_failed_membership_is_unknown() {
    // A failed membership read is UNKNOWN, never silently
    // skipped — and the direct and assignee arms still win
    // when they match, so the failure only surfaces when
    // nothing else names the user.
    let url = "https://api.github.com/orgs/geckonia/teams/reviewers/memberships/octocat";
    let http = FakeHttpClient::new().with_status(url, 401, "unauthorized");
    let source = github_source(&http);
    let (discovery, _) =
        classify_github_row(&source, &github_row("alice", &[], &["reviewers"], &[]), 10);
    assert!(discovery.bucket_github.is_empty());
    assert_eq!(discovery.unknown_items.len(), 1);
    assert!(
        discovery.unknown_items[0]
            .reason
            .contains("team membership read failed")
    );
    // A direct ask on the same row buckets it despite the
    // failed team read.
    let (discovery, _) = classify_github_row(
        &source,
        &github_row("alice", &["octocat"], &["reviewers"], &[]),
        10,
    );
    assert_eq!(discovery.bucket_github.len(), 1);
    assert!(discovery.unknown_items.is_empty());
    let _ = crate::error::take_auth_rejection();
}

#[test]
fn classify_github_team_auth_rejection_stops_ask_loop() {
    // The first team read 401s: the second team's read must
    // not present the same token within the same row.
    let _ = crate::error::take_auth_rejection();
    let http = FakeHttpClient::new()
        .with_status(
            "https://api.github.com/orgs/geckonia/teams/team-a/memberships/octocat",
            401,
            "unauthorized",
        )
        .with(
            "https://api.github.com/orgs/geckonia/teams/team-b/memberships/octocat",
            r#"{"state": "active"}"#,
        );
    let source = github_source(&http);
    let (discovery, lookups) = classify_github_row(
        &source,
        &github_row("alice", &[], &["team-a", "team-b"], &[]),
        10,
    );
    assert_eq!(lookups, 1, "second team presented after rejection");
    assert!(discovery.bucket_github.is_empty());
    assert_eq!(discovery.unknown_items.len(), 1);
    assert!(crate::error::take_auth_rejection().is_some());
}

#[test]
fn classify_github_team_refusal_stops_ask_loop() {
    // A forbidden or rate-limited team read stops the ask
    // loop like an auth rejection: the second team's read
    // must not present the same token within the same row.
    for status in [403, 429] {
        let _ = crate::error::take_auth_rejection();
        let http = FakeHttpClient::new()
            .with_status(
                "https://api.github.com/orgs/geckonia/teams/team-a/memberships/octocat",
                status,
                "refused",
            )
            .with(
                "https://api.github.com/orgs/geckonia/teams/team-b/memberships/octocat",
                r#"{"state": "active"}"#,
            );
        let source = github_source(&http);
        let (discovery, lookups) = classify_github_row(
            &source,
            &github_row("alice", &[], &["team-a", "team-b"], &[]),
            10,
        );
        assert_eq!(lookups, 1, "status {status}: second team presented");
        assert!(discovery.bucket_github.is_empty(), "status {status}");
        assert_eq!(discovery.unknown_items.len(), 1, "status {status}");
    }
}

#[test]
fn classify_github_detail_budget_reached_is_unknown() {
    // Past the shared detail budget the membership read is not
    // attempted: the item reads UNKNOWN with the budget reason.
    let url = "https://api.github.com/orgs/geckonia/teams/reviewers/memberships/octocat";
    let http = FakeHttpClient::new().with(url, r#"{"state": "active"}"#);
    let source = github_source(&http);
    let (discovery, lookups) =
        classify_github_row(&source, &github_row("alice", &[], &["reviewers"], &[]), 0);
    assert!(discovery.bucket_github.is_empty());
    assert_eq!(discovery.unknown_items.len(), 1);
    assert_eq!(discovery.unknown_items[0].reason, "detail budget reached");
    assert_eq!(lookups, 0);
    assert!(http.bearer_gets().is_empty());
}

#[test]
fn classify_github_cached_team_ask_spends_no_lookup() {
    // The first team re-verification spends one lookup and
    // caches the membership; the second row asking the same
    // team buckets on the cache without spending — past a
    // spent budget, the cached read still buckets instead of
    // reading UNKNOWN.
    let url = "https://api.github.com/orgs/geckonia/teams/reviewers/memberships/octocat";
    let http = FakeHttpClient::new().with(url, r#"{"state": "active"}"#);
    let source = github_source(&http);
    let mut discovery = ReviewerDiscovery::default();
    let mut lookups = 0usize;
    classify_github(
        &source,
        "octocat",
        &github_row("alice", &[], &["reviewers"], &[]),
        &mut lookups,
        1,
        None,
        &mut discovery,
    );
    assert_eq!(discovery.bucket_github.len(), 1);
    assert_eq!(lookups, 1);
    classify_github(
        &source,
        "octocat",
        &github_row("bob", &[], &["reviewers"], &[]),
        &mut lookups,
        1,
        None,
        &mut discovery,
    );
    assert_eq!(discovery.bucket_github.len(), 2);
    assert!(discovery.unknown_items.is_empty());
    assert_eq!(lookups, 1);
    // The membership was read once: the second row served
    // from the cache.
    assert_eq!(
        http.bearer_gets()
            .iter()
            .filter(|got| got.as_str() == url)
            .count(),
        1
    );
}

#[test]
fn classify_github_non_open_row_is_skipped() {
    let http = FakeHttpClient::new();
    let source = github_source(&http);
    let mut row = github_row("alice", &["octocat"], &[], &[]);
    row.status = "closed".to_string();
    let (discovery, _) = classify_github_row(&source, &row, 10);
    assert!(discovery.bucket_github.is_empty());
    assert!(discovery.unknown_items.is_empty());
}

#[test]
fn classify_gitlab_reviewer_ask_and_assignee_bucket() {
    // Asked of the user by exact username — with GitLab's
    // `opened` spelling.
    let mut discovery = ReviewerDiscovery::default();
    classify_gitlab(
        "octocat",
        &gitlab_row("alice", &["octocat"], &[]),
        None,
        &mut discovery,
    );
    assert_eq!(discovery.bucket_gitlab.len(), 1);
    assert!(discovery.unknown_items.is_empty());
    // The `open` spelling classifies the same way.
    let mut row = gitlab_row("alice", &["octocat"], &[]);
    row.status = "open".to_string();
    let mut discovery = ReviewerDiscovery::default();
    classify_gitlab("octocat", &row, None, &mut discovery);
    assert_eq!(discovery.bucket_gitlab.len(), 1);
    // Assigned to the user by exact username.
    let mut discovery = ReviewerDiscovery::default();
    classify_gitlab(
        "octocat",
        &gitlab_row("alice", &[], &["octocat"]),
        None,
        &mut discovery,
    );
    assert_eq!(discovery.bucket_gitlab.len(), 1);
    // Asked of someone else: no bucket, no unknown.
    let mut discovery = ReviewerDiscovery::default();
    classify_gitlab(
        "octocat",
        &gitlab_row("alice", &["carol"], &["bob"]),
        None,
        &mut discovery,
    );
    assert!(discovery.bucket_gitlab.is_empty());
    assert!(discovery.unknown_items.is_empty());
}

#[test]
fn classify_gitlab_nested_target_scopes_on_the_last_segment() {
    // A nested GitLab path scopes on its project: an ask on a
    // queued project buckets, an ask on any other project does
    // not — the row never bypasses the filter as unparsable.
    let packages: BTreeSet<String> = ["project".to_string()].into_iter().collect();
    let mut row = gitlab_row("alice", &["octocat"], &[]);
    row.target = "group/sub/project".to_string();
    let mut discovery = ReviewerDiscovery::default();
    let scope = QueuedPackageMembership::prepare(ForgeKind::GitLab, &packages);
    classify_gitlab("octocat", &row, Some(&scope), &mut discovery);
    assert_eq!(discovery.bucket_gitlab.len(), 1);
    let mut other = gitlab_row("alice", &["octocat"], &[]);
    other.target = "group/sub/other".to_string();
    let mut discovery = ReviewerDiscovery::default();
    classify_gitlab("octocat", &other, Some(&scope), &mut discovery);
    assert!(discovery.bucket_gitlab.is_empty());
}

#[test]
fn classify_gitlab_closed_row_is_skipped() {
    let mut row = gitlab_row("alice", &["octocat"], &[]);
    row.status = "merged".to_string();
    let mut discovery = ReviewerDiscovery::default();
    classify_gitlab("octocat", &row, None, &mut discovery);
    assert!(discovery.bucket_gitlab.is_empty());
    assert!(discovery.unknown_items.is_empty());
}

#[test]
fn classify_gitlab_nested_group_target_reaches_the_leg() {
    // A merge request in a nested GitLab group keeps its full
    // path as the target, and the leg buckets it on the
    // reviewer ask — the multi-segment path is not dropped
    // before classification.
    let row = review_row(
        "gitlab:gitlab.example.com:42!7",
        "alice",
        "group/subgroup/project",
        "opened",
        &["octocat"],
        &[],
        &[],
    );
    let mut discovery = ReviewerDiscovery::default();
    classify_gitlab("octocat", &row, None, &mut discovery);
    assert_eq!(discovery.bucket_gitlab.len(), 1);
    assert_eq!(discovery.bucket_gitlab[0].target, "group/subgroup/project");
}

#[test]
fn discover_leg_over_review_rows_drops_own_items_and_truncates() {
    let mut discovery = ReviewerDiscovery::default();
    let rows = vec![
        github_row("alice", &["octocat"], &[], &[]),
        github_row("octocat", &["octocat"], &[], &[]),
        github_row("bob", &["octocat"], &[], &[]),
    ];
    let outcome = discover_leg(
        || Ok::<Vec<ReviewRow>, String>(rows),
        "github",
        "GitHub",
        None,
        Some("octocat"),
        1,
        None,
        ForgeKind::GitHub,
        &mut discovery,
        &mut |_user, row: &ReviewRow, leg_discovery| {
            leg_discovery.bucket_github.push(row.clone());
        },
    );
    // The own row drops before the cap, so the cap covers the
    // two foreign rows and truncates at one shown.
    assert_eq!(outcome, LegOutcome::Truncated { shown: 1 });
    assert_eq!(discovery.bucket_github.len(), 1);
    assert_eq!(discovery.bucket_github[0].author, "alice");
    assert!(
        discovery
            .warnings
            .iter()
            .any(|warning| warning.contains("truncated"))
    );
}

#[test]
fn discover_leg_drops_case_variant_own_items_on_github() {
    // A case-variant own row drops like an exact one: GitHub
    // logins fold case, so "OCTOCAT" is the acting user
    // "octocat", not a foreign row against the cap.
    let mut discovery = ReviewerDiscovery::default();
    let mut own = github_row("OCTOCAT", &["octocat"], &[], &[]);
    own.handle = "github:github.com:geckonia/freshcrab#11".to_string();
    let rows = vec![own, github_row("bob", &["octocat"], &[], &[])];
    let outcome = discover_leg(
        || Ok::<Vec<ReviewRow>, String>(rows),
        "github",
        "GitHub",
        None,
        Some("octocat"),
        1,
        None,
        ForgeKind::GitHub,
        &mut discovery,
        &mut |_user, row: &ReviewRow, leg_discovery| {
            leg_discovery.bucket_github.push(row.clone());
        },
    );
    assert_eq!(outcome, LegOutcome::Known);
    assert_eq!(discovery.bucket_github.len(), 1);
    assert_eq!(discovery.bucket_github[0].author, "bob");
}

#[test]
fn discover_leg_truncation_warning_names_the_host() {
    // The per-host arms pass the host: a leg truncated at
    // its cap warns with the host it came from, so a
    // multi-host deployment says which leg truncated.
    let mut discovery = ReviewerDiscovery::default();
    let rows = vec![
        github_row("alice", &["octocat"], &[], &[]),
        github_row("bob", &["octocat"], &[], &[]),
    ];
    let outcome = discover_leg(
        || Ok::<Vec<ReviewRow>, String>(rows),
        "github",
        "GitHub",
        Some("ghe.example.com"),
        Some("octocat"),
        1,
        None,
        ForgeKind::GitHub,
        &mut discovery,
        &mut |_user, row: &ReviewRow, leg_discovery| {
            leg_discovery.bucket_github.push(row.clone());
        },
    );
    assert_eq!(outcome, LegOutcome::Truncated { shown: 1 });
    assert!(
        discovery
            .warnings
            .iter()
            .any(|warning| warning.contains("truncated") && warning.contains("ghe.example.com"))
    );
}

#[test]
fn discover_leg_stops_classifying_after_auth_rejection() {
    let _ = crate::error::take_auth_rejection();
    let rows = vec![
        review_row("obs:1", "alice", "devel:foo/foo", "open", &[], &[], &[]),
        review_row("obs:2", "alice", "devel:bar/bar", "open", &[], &[], &[]),
        review_row("obs:3", "alice", "devel:baz/baz", "open", &[], &[], &[]),
    ];
    let mut discovery = ReviewerDiscovery::default();
    let mut classified = 0usize;
    let leg = discover_leg(
        || Ok::<Vec<ReviewRow>, String>(rows),
        "obs",
        "OBS",
        None,
        Some("bob"),
        0,
        None,
        ForgeKind::Obs,
        &mut discovery,
        &mut |_user, _row, _discovery| {
            classified += 1;
            crate::error::note_auth_rejection("rejected".to_string());
        },
    );
    assert_eq!(classified, 1, "classified past an auth rejection");
    // The break leaves listed rows unseen, so the leg is
    // UNKNOWN, never Known: a Known leg would let a complete
    // poll retire listed unknowns it never observed.
    assert!(
        matches!(&leg, LegOutcome::Unknown(reason) if reason.contains("credentials already rejected")),
        "{leg:?}"
    );
    assert_eq!(discovery.seen_handles.len(), 1);
    assert!(discovery.seen_handles.contains("obs:1"));
    assert!(
        discovery
            .warnings
            .iter()
            .any(|warning| warning.contains("UNKNOWN"))
    );
    let _ = crate::error::take_auth_rejection();
}

#[test]
fn auth_break_does_not_retire_an_unseen_listed_unknown() {
    // A listed unknown on a row the auth break never reached
    // survives the poll: the leg reads UNKNOWN, so the poll
    // is incomplete and retirement does not run.
    let path = tmp_path("auth-break-retirement");
    let mut store = Queue::open(&path).unwrap();
    let (added, _) = store.merge_unknown_items(
        "default",
        &[UnknownItem {
            handle: "obs:3".to_string(),
            target: "devel:baz/baz".to_string(),
            reason: "target repository is not project/package".to_string(),
        }],
        &BTreeSet::new(),
        true,
        "2026-12-20T09:00:00Z",
        &live(),
    );
    assert_eq!(added, 1);
    let _ = crate::error::take_auth_rejection();
    let rows = vec![
        review_row("obs:1", "alice", "devel:foo/foo", "open", &[], &[], &[]),
        review_row("obs:2", "alice", "devel:bar/bar", "open", &[], &[], &[]),
        review_row("obs:3", "alice", "devel:baz/baz", "open", &[], &[], &[]),
    ];
    let mut discovery = ReviewerDiscovery::default();
    discovery.obs_leg = discover_leg(
        || Ok::<Vec<ReviewRow>, String>(rows),
        "obs",
        "OBS",
        None,
        Some("bob"),
        0,
        None,
        ForgeKind::Obs,
        &mut discovery,
        &mut |_user, _row, _discovery| {
            crate::error::note_auth_rejection("rejected".to_string());
        },
    );
    let _ = crate::error::take_auth_rejection();
    assert!(matches!(discovery.obs_leg, LegOutcome::Unknown(_)));
    assert!(!discovery.seen_handles.contains("obs:3"));
    let poll_complete = discovery.obs_leg.is_known()
        && discovery.gitea_leg.is_known()
        && discovery.github_leg.is_known()
        && discovery.gitlab_leg.is_known();
    assert!(!poll_complete);
    let (_, removed) = store.merge_unknown_items(
        "default",
        &discovery.unknown_items,
        &discovery.seen_handles,
        poll_complete,
        "2026-12-20T09:30:00Z",
        &live(),
    );
    assert_eq!(removed, 0);
    assert_eq!(store.unknown_items().len(), 1);
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(format!("{path}.lock"));
}

#[test]
fn discover_leg_dedupes_identity_before_the_cap() {
    // A repeated row neither double-buckets nor consumes a
    // cap slot a unique row needs; the repeat still
    // truncates, because the raw list no longer proves
    // complete enumeration.
    let mut discovery = ReviewerDiscovery::default();
    let rows = vec![
        review_row(
            "github:github.com:geckonia/freshcrab#12",
            "alice",
            "geckonia/freshcrab",
            "open",
            &["octocat"],
            &[],
            &[],
        ),
        review_row(
            "github:github.com:Geckonia/Freshcrab#12",
            "alice",
            "geckonia/freshcrab",
            "open",
            &["octocat"],
            &[],
            &[],
        ),
        review_row(
            "github:github.com:geckonia/freshcrab#13",
            "bob",
            "geckonia/freshcrab",
            "open",
            &["octocat"],
            &[],
            &[],
        ),
    ];
    let outcome = discover_leg(
        || Ok::<Vec<ReviewRow>, String>(rows),
        "github",
        "GitHub",
        None,
        Some("octocat"),
        2,
        None,
        ForgeKind::GitHub,
        &mut discovery,
        &mut |_user, row: &ReviewRow, leg_discovery| {
            leg_discovery.bucket_github.push(row.clone());
        },
    );
    assert_eq!(outcome, LegOutcome::Truncated { shown: 2 });
    assert_eq!(discovery.bucket_github.len(), 2);
    assert_eq!(discovery.seen_handles.len(), 2);
    assert!(
        discovery
            .warnings
            .iter()
            .any(|warning| warning.contains("duplicate"))
    );
}

#[test]
fn discover_leg_duplicate_retained_after_dropped_copy_warns_retained() {
    // The first copy is closed and drops; the repeat is
    // the copy retained. The leg still truncates (the raw
    // list no longer proves complete enumeration), but the
    // warning must not claim the duplicate row was
    // dropped: diagnostics align with the retained rows.
    let mut discovery = ReviewerDiscovery::default();
    let rows = vec![
        review_row(
            "github:github.com:geckonia/freshcrab#12",
            "alice",
            "geckonia/freshcrab",
            "closed",
            &["octocat"],
            &[],
            &[],
        ),
        review_row(
            "github:github.com:geckonia/freshcrab#12",
            "alice",
            "geckonia/freshcrab",
            "open",
            &["octocat"],
            &[],
            &[],
        ),
    ];
    let outcome = discover_leg(
        || Ok::<Vec<ReviewRow>, String>(rows),
        "github",
        "GitHub",
        None,
        Some("octocat"),
        0,
        None,
        ForgeKind::GitHub,
        &mut discovery,
        &mut |_user, row: &ReviewRow, leg_discovery| {
            leg_discovery.bucket_github.push(row.clone());
        },
    );
    assert_eq!(outcome, LegOutcome::Truncated { shown: 1 });
    assert_eq!(discovery.bucket_github.len(), 1);
    assert!(
        discovery
            .warnings
            .iter()
            .any(|warning| warning.contains("duplicate") && warning.contains("retained")),
        "{:?}",
        discovery.warnings
    );
    assert!(
        !discovery
            .warnings
            .iter()
            .any(|warning| warning.contains("duplicate rows dropped")),
        "{:?}",
        discovery.warnings
    );
}

#[test]
fn discover_leg_drops_wrong_arm_and_closed_rows_before_the_cap() {
    // A row from another arm is malformed for this leg: it
    // drops before the cap and truncates. A closed row drops
    // before the cap without truncating: its closure is the
    // fresh list state, like the GitHub/GitLab classifiers.
    let mut discovery = ReviewerDiscovery::default();
    let rows = vec![
        review_row(
            "gitlab:gitlab.example.com:42!7",
            "alice",
            "group/project",
            "opened",
            &["octocat"],
            &[],
            &[],
        ),
        review_row(
            "github:github.com:geckonia/freshcrab#12",
            "alice",
            "geckonia/freshcrab",
            "closed",
            &["octocat"],
            &[],
            &[],
        ),
        review_row(
            "github:github.com:geckonia/freshcrab#13",
            "bob",
            "geckonia/freshcrab",
            "open",
            &["octocat"],
            &[],
            &[],
        ),
    ];
    let outcome = discover_leg(
        || Ok::<Vec<ReviewRow>, String>(rows),
        "github",
        "GitHub",
        None,
        Some("octocat"),
        1,
        None,
        ForgeKind::GitHub,
        &mut discovery,
        &mut |_user, row: &ReviewRow, leg_discovery| {
            leg_discovery.bucket_github.push(row.clone());
        },
    );
    assert_eq!(outcome, LegOutcome::Truncated { shown: 1 });
    assert_eq!(discovery.bucket_github.len(), 1);
    assert_eq!(discovery.bucket_github[0].author, "bob");
    assert_eq!(discovery.seen_handles.len(), 1);
}

#[test]
fn discover_leg_non_open_summary_truncates_without_consuming_the_cap() {
    // The OBS/Gitea searches ask for open rows only: a
    // non-open summary is a malformed answer, not fresh
    // closure state, so it drops before the cap and
    // truncates the leg — a Known leg would let a complete
    // poll retire unseen unknowns on an enumeration the
    // malformed row disproves. The same row truncates in
    // the registry poll and counts unresolved in the
    // review-queue scan.
    let mut discovery = ReviewerDiscovery::default();
    let rows = vec![
        summary(PullRequestRef::Obs(1), "alice", PullRequestStatus::Declined),
        summary(PullRequestRef::Obs(2), "bob", PullRequestStatus::Open),
    ];
    let outcome = discover_leg(
        || Ok::<Vec<PullRequestSummary>, String>(rows),
        "obs",
        "OBS",
        None,
        Some("carol"),
        1,
        None,
        ForgeKind::Obs,
        &mut discovery,
        &mut |_user, row: &PullRequestSummary, leg_discovery| {
            leg_discovery.bucket_b.push(row.clone());
        },
    );
    assert_eq!(outcome, LegOutcome::Truncated { shown: 1 });
    assert_eq!(discovery.bucket_b.len(), 1);
    assert_eq!(discovery.bucket_b[0].reference, PullRequestRef::Obs(2));
    assert!(
        discovery
            .warnings
            .iter()
            .any(|warning| warning.contains("malformed"))
    );
    // The Gitea leg reads the same way.
    let mut discovery = ReviewerDiscovery::default();
    let rows = vec![summary(
        PullRequestRef::Gitea {
            owner: "alice".to_string(),
            repo: "foo".to_string(),
            number: 1,
        },
        "alice",
        PullRequestStatus::Closed,
    )];
    let outcome = discover_leg(
        || Ok::<Vec<PullRequestSummary>, String>(rows),
        "gitea",
        "Gitea",
        None,
        Some("carol"),
        0,
        None,
        ForgeKind::Gitea,
        &mut discovery,
        &mut |_user, row: &PullRequestSummary, leg_discovery| {
            leg_discovery.bucket_c.push(row.clone());
        },
    );
    assert_eq!(outcome, LegOutcome::Truncated { shown: 0 });
    assert!(discovery.bucket_c.is_empty());
}

#[test]
fn classify_obs_closed_detail_does_not_bucket() {
    // The summary listed open; the fresh detail is declined
    // with a pending ask of the user. The detail state wins:
    // no bucket, no unknown.
    let mut detail = pull_request(
        PullRequestRef::Obs(1),
        "alice",
        vec![opinion("user carol", None, None)],
        None,
    );
    detail.status = PullRequestStatus::Declined;
    let source = FakeSource::new(vec![])
        .with_search(
            PullRequestBackend::Obs,
            Ok(vec![summary(
                PullRequestRef::Obs(1),
                "alice",
                PullRequestStatus::Open,
            )]),
        )
        .with_search(PullRequestBackend::Gitea, Ok(vec![]))
        .with_show("obs:1", Ok(detail));
    let mut lookups = 0usize;
    let discovery = reviewer_discovery_split(
        &source,
        &source,
        &source,
        Some("carol"),
        Some("carol"),
        0,
        10,
        &mut lookups,
        None,
    );
    assert!(discovery.bucket_a.is_empty());
    assert!(discovery.bucket_b.is_empty());
    assert!(discovery.unknown_items.is_empty());
    assert!(discovery.seen_handles.contains("obs:1"));
}

#[test]
fn classify_gitea_closed_detail_does_not_bucket() {
    let reference = PullRequestRef::Gitea {
        owner: "alice".to_string(),
        repo: "foo".to_string(),
        number: 1,
    };
    let mut detail = pull_request(
        reference.clone(),
        "alice",
        vec![opinion("carol", None, None)],
        None,
    );
    detail.status = PullRequestStatus::Closed;
    let source = FakeSource::new(vec![])
        .with_search(PullRequestBackend::Obs, Ok(vec![]))
        .with_search(
            PullRequestBackend::Gitea,
            Ok(vec![summary(reference, "alice", PullRequestStatus::Open)]),
        )
        .with_show("gitea:alice/foo#1", Ok(detail));
    let mut lookups = 0usize;
    let discovery = reviewer_discovery_split(
        &source,
        &source,
        &source,
        Some("carol"),
        Some("carol"),
        0,
        10,
        &mut lookups,
        None,
    );
    assert!(discovery.bucket_c.is_empty());
    assert!(discovery.unknown_items.is_empty());
}

#[test]
fn classify_obs_mismatched_detail_reference_is_unknown() {
    // The detail read answered a different request: its asks
    // prove nothing about the listed row, so the row reads
    // UNKNOWN instead of bucketing on the wrong item.
    let detail = pull_request(
        PullRequestRef::Obs(99),
        "alice",
        vec![opinion("user carol", None, None)],
        None,
    );
    let source = FakeSource::new(vec![])
        .with_search(
            PullRequestBackend::Obs,
            Ok(vec![summary(
                PullRequestRef::Obs(1),
                "alice",
                PullRequestStatus::Open,
            )]),
        )
        .with_search(PullRequestBackend::Gitea, Ok(vec![]))
        .with_show("obs:1", Ok(detail));
    let mut lookups = 0usize;
    let discovery = reviewer_discovery_split(
        &source,
        &source,
        &source,
        Some("carol"),
        Some("carol"),
        0,
        10,
        &mut lookups,
        None,
    );
    assert!(discovery.bucket_a.is_empty());
    assert!(discovery.bucket_b.is_empty());
    assert_eq!(discovery.unknown_items.len(), 1);
    assert_eq!(discovery.unknown_items[0].handle, "obs:1");
    assert!(
        discovery.unknown_items[0]
            .reason
            .contains("detail reference mismatch"),
        "{}",
        discovery.unknown_items[0].reason
    );
    assert!(!discovery.unknown_items[0].is_stable());
}

#[test]
fn classify_gitea_mismatched_detail_reference_is_unknown() {
    let reference = PullRequestRef::Gitea {
        owner: "alice".to_string(),
        repo: "foo".to_string(),
        number: 1,
    };
    let detail = pull_request(
        PullRequestRef::Gitea {
            owner: "alice".to_string(),
            repo: "foo".to_string(),
            number: 99,
        },
        "alice",
        vec![opinion("carol", None, None)],
        None,
    );
    let source = FakeSource::new(vec![])
        .with_search(PullRequestBackend::Obs, Ok(vec![]))
        .with_search(
            PullRequestBackend::Gitea,
            Ok(vec![summary(reference, "alice", PullRequestStatus::Open)]),
        )
        .with_show("gitea:alice/foo#1", Ok(detail));
    let mut lookups = 0usize;
    let discovery = reviewer_discovery_split(
        &source,
        &source,
        &source,
        Some("carol"),
        Some("carol"),
        0,
        10,
        &mut lookups,
        None,
    );
    assert!(discovery.bucket_c.is_empty());
    assert_eq!(discovery.unknown_items.len(), 1);
    assert_eq!(discovery.unknown_items[0].handle, "gitea:alice/foo#1");
    assert!(
        discovery.unknown_items[0]
            .reason
            .contains("detail reference mismatch")
    );
}

#[test]
fn classify_gitea_detail_in_server_case_buckets() {
    // The listed row spells owner/repo in one case, the
    // detail answers in the server's case: same pull
    // request, so its asks bucket the row instead of
    // reading unknown.
    let reference = PullRequestRef::Gitea {
        owner: "Alice".to_string(),
        repo: "Foo".to_string(),
        number: 1,
    };
    let detail = pull_request(
        PullRequestRef::Gitea {
            owner: "alice".to_string(),
            repo: "foo".to_string(),
            number: 1,
        },
        "alice",
        vec![opinion("carol", None, None)],
        None,
    );
    let source = FakeSource::new(vec![])
        .with_search(PullRequestBackend::Obs, Ok(vec![]))
        .with_search(
            PullRequestBackend::Gitea,
            Ok(vec![summary(reference, "alice", PullRequestStatus::Open)]),
        )
        .with_show("gitea:Alice/Foo#1", Ok(detail));
    let mut lookups = 0usize;
    let discovery = reviewer_discovery_split(
        &source,
        &source,
        &source,
        Some("carol"),
        Some("carol"),
        0,
        10,
        &mut lookups,
        None,
    );
    assert_eq!(discovery.bucket_c.len(), 1);
    assert!(discovery.unknown_items.is_empty());
}

#[test]
fn discover_leg_listing_failure_is_unknown() {
    let mut discovery = ReviewerDiscovery::default();
    discovery.gitlab_leg = discover_leg(
        || Err::<Vec<ReviewRow>, String>("poll failed".to_string()),
        "gitlab",
        "GitLab",
        None,
        Some("octocat"),
        0,
        None,
        ForgeKind::GitLab,
        &mut discovery,
        &mut |_user, _row: &ReviewRow, _leg_discovery| {},
    );
    assert_eq!(
        discovery.gitlab_leg,
        LegOutcome::Unknown("poll failed".to_string())
    );
    assert!(
        discovery
            .warnings
            .iter()
            .any(|warning| warning.contains("poll failed"))
    );
    assert!(!discovery.is_complete());
}

#[test]
fn discover_leg_without_identity_is_unknown() {
    let mut discovery = ReviewerDiscovery::default();
    let outcome: LegOutcome = discover_leg(
        || Ok::<Vec<ReviewRow>, String>(vec![github_row("alice", &["octocat"], &[], &[])]),
        "github",
        "GitHub",
        None,
        None,
        0,
        None,
        ForgeKind::GitHub,
        &mut discovery,
        &mut |_user, _row, _leg_discovery| {},
    );
    assert!(matches!(outcome, LegOutcome::Unknown(_)));
    assert!(discovery.bucket_github.is_empty());
}

#[test]
fn discover_leg_listing_failure_beats_missing_identity() {
    // The listing runs before the identity check: a poll
    // failure surfaces with its own reason instead of hiding
    // behind the no-identity UNKNOWN.
    let mut discovery = ReviewerDiscovery::default();
    let outcome: LegOutcome = discover_leg(
        || Err::<Vec<ReviewRow>, String>("poll failed".to_string()),
        "github",
        "GitHub",
        None,
        None,
        0,
        None,
        ForgeKind::GitHub,
        &mut discovery,
        &mut |_user, _row, _leg_discovery| {},
    );
    assert_eq!(outcome, LegOutcome::Unknown("poll failed".to_string()));
    assert!(
        discovery
            .warnings
            .iter()
            .any(|warning| warning.contains("poll failed"))
    );
}

#[test]
fn unknown_reason_stability_splits_stable_from_transient() {
    // Stable: a property of the item's own data — an
    // unparsable target, an unprovable maintainer grant, an
    // ask shape the daemon cannot evaluate, a team ask that
    // carries no verifiable identity. Transient: a read that
    // may succeed next run. An unrecognized reason defaults
    // to transient: it fails closed until classified here.
    for reason in [
        "target repository is not project/package",
        "unprovable maintainer grant for scarabeusiv: the entry collides with a group id and carries neither whois email nor realname",
        "unrecognized review target part: \"group foo\"",
        "team review @123 carries no team id: membership cannot be verified",
        "team review foo-team carries no resolvable org: membership cannot be verified",
        "team review carries no team slug: membership cannot be verified",
    ] {
        assert!(
            UnknownItem::reason_is_stable(reason),
            "{reason} must read stable"
        );
    }
    for reason in [
        "detail budget reached",
        "detail fetch failed: boom",
        "group list read failed: boom",
        "maintainer read failed: boom",
        "project maintainer read failed: boom",
        "team membership read failed: boom",
        "something new",
    ] {
        assert!(
            !UnknownItem::reason_is_stable(reason),
            "{reason} must read transient"
        );
    }
}

#[test]
fn four_leg_completion_covers_every_leg() {
    let discovery = ReviewerDiscovery::default();
    assert!(discovery.is_complete());
    assert!(discovery.check_complete().is_ok());
    assert_eq!(discovery.total(), 0);
    // One unknown leg fails closed, whichever leg it is.
    for set_unknown in [
        |discovery: &mut ReviewerDiscovery| {
            discovery.obs_leg = LegOutcome::Unknown("obs down".to_string());
        },
        |discovery: &mut ReviewerDiscovery| {
            discovery.gitea_leg = LegOutcome::Unknown("gitea down".to_string());
        },
        |discovery: &mut ReviewerDiscovery| {
            discovery.github_leg = LegOutcome::Unknown("github down".to_string());
        },
        |discovery: &mut ReviewerDiscovery| {
            discovery.gitlab_leg = LegOutcome::Unknown("gitlab down".to_string());
        },
    ] {
        let mut discovery = ReviewerDiscovery::default();
        set_unknown(&mut discovery);
        assert!(!discovery.is_complete());
        assert!(discovery.check_complete().is_err());
    }
    // A truncated leg fails closed too.
    let discovery = ReviewerDiscovery {
        gitlab_leg: LegOutcome::Truncated { shown: 2 },
        ..ReviewerDiscovery::default()
    };
    assert!(!discovery.is_complete());
    assert!(discovery.check_complete().is_err());
    // Unreadable items fail closed even with known legs.
    let mut discovery = ReviewerDiscovery::default();
    discovery.unknown_items.push(UnknownItem {
        handle: "github:github.com:geckonia/freshcrab#12".to_string(),
        target: "geckonia/freshcrab".to_string(),
        reason: "detail budget reached".to_string(),
    });
    assert!(!discovery.is_complete());
    assert!(discovery.check_complete().is_err());
    // All four legs known, buckets filled: complete, and the
    // total sums all five buckets.
    let mut discovery = ReviewerDiscovery::default();
    discovery.bucket_a.push(summary(
        PullRequestRef::Obs(1),
        "alice",
        PullRequestStatus::Open,
    ));
    discovery
        .bucket_github
        .push(github_row("alice", &["octocat"], &[], &[]));
    discovery
        .bucket_gitlab
        .push(gitlab_row("alice", &["octocat"], &[]));
    assert!(discovery.is_complete());
    assert!(discovery.check_complete().is_ok());
    assert_eq!(discovery.total(), 3);
}

// -- Updater discovery -------------------------------------------

#[test]
fn updater_complete_and_coverage_states() {
    let repology = FakeProbe {
        name: "repology",
        read: SourceRead::Ok,
    };
    let anitya = FakeProbe {
        name: "anitya",
        read: SourceRead::NotFound,
    };
    let discovery =
        UpdaterDiscovery::evaluate(&["foo".to_string()], &[&repology, &anitya], &[]).unwrap();
    assert_eq!(discovery.verdict, CoverageVerdict::Complete);
    assert!(discovery.warnings.is_empty());
    assert_eq!(
        discovery.source_states(),
        vec![
            ("repology".to_string(), SourceState::Ok),
            ("anitya".to_string(), SourceState::Ok),
        ]
    );
    // A 404 is a fact, not a loss: the item state is Ok.
    assert_eq!(
        discovery.source_state_updates(),
        vec![
            SourceStateUpdate {
                package: "foo".to_string(),
                source: "repology".to_string(),
                state: SourceState::Ok,
            },
            SourceStateUpdate {
                package: "foo".to_string(),
                source: "anitya".to_string(),
                state: SourceState::Ok,
            },
        ]
    );
}

#[test]
fn updater_lost_source_degrades_with_warning_and_partial_verdict() {
    let repology = FakeProbe {
        name: "repology",
        read: SourceRead::Ok,
    };
    let anitya = FakeProbe {
        name: "anitya",
        read: SourceRead::Lost("connection refused".to_string()),
    };
    let discovery = UpdaterDiscovery::evaluate(
        &["foo".to_string(), "bar".to_string()],
        &[&repology, &anitya],
        &[],
    )
    .unwrap();
    assert_eq!(
        discovery.verdict,
        CoverageVerdict::Partial {
            lost: vec!["anitya".to_string()],
            undetermined: vec![],
        }
    );
    // One WARNING per lost source, deduped across packages.
    assert_eq!(discovery.warnings.len(), 1);
    assert!(discovery.warnings[0].contains("anitya"));
    assert_eq!(
        discovery.source_states(),
        vec![
            ("repology".to_string(), SourceState::Ok),
            ("anitya".to_string(), SourceState::Lost),
        ]
    );
    let foo = discovery
        .packages
        .iter()
        .find(|p| p.package == "foo")
        .unwrap();
    assert_eq!(foo.lost, vec!["anitya".to_string()]);
}

#[test]
fn updater_lost_source_collapses_reasons_to_one_warning_line() {
    // One source lost with a different reason per package
    // is one warning line: packages named with a count,
    // the first reason, and the other reasons counted.
    struct PerPackageLost;
    impl SourceProbe for PerPackageLost {
        fn source_name(&self) -> &'static str {
            "distrowatch"
        }
        fn probe(&self, package: &str) -> SourceRead {
            SourceRead::Lost(format!("down for {package}"))
        }
    }
    let packages: Vec<String> = (1..=7).map(|n| format!("pkg{n}")).collect();
    let discovery = UpdaterDiscovery::evaluate(&packages, &[&PerPackageLost], &[]).unwrap();
    assert_eq!(discovery.warnings.len(), 1, "{:?}", discovery.warnings);
    let warning = &discovery.warnings[0];
    assert!(
        warning.starts_with("WARNING: source distrowatch lost for pkg1, pkg2"),
        "{warning}"
    );
    assert!(warning.contains("(+2 more)"), "{warning}");
    assert!(
        warning.contains("down for pkg1 (+6 other error(s))"),
        "{warning}"
    );
}

#[test]
fn updater_partially_lost_source_is_degraded() {
    // Repology answers foo but loses bar: run-level Degraded.
    struct SplitProbe;
    impl SourceProbe for SplitProbe {
        fn source_name(&self) -> &'static str {
            "repology"
        }
        fn probe(&self, package: &str) -> SourceRead {
            if package == "foo" {
                SourceRead::Ok
            } else {
                SourceRead::Lost("timeout".to_string())
            }
        }
    }
    let probe = SplitProbe;
    let discovery =
        UpdaterDiscovery::evaluate(&["foo".to_string(), "bar".to_string()], &[&probe], &[])
            .unwrap();
    assert_eq!(
        discovery.source_states(),
        vec![("repology".to_string(), SourceState::Degraded)]
    );
    assert!(matches!(discovery.verdict, CoverageVerdict::Partial { .. }));
}

#[test]
fn updater_no_source_determines_a_package() {
    let repology = FakeProbe {
        name: "repology",
        read: SourceRead::NotFound,
    };
    let anitya = FakeProbe {
        name: "anitya",
        read: SourceRead::Lost("down".to_string()),
    };
    let discovery =
        UpdaterDiscovery::evaluate(&["ghost".to_string()], &[&repology, &anitya], &[]).unwrap();
    assert_eq!(
        discovery.verdict,
        CoverageVerdict::Partial {
            lost: vec!["anitya".to_string()],
            undetermined: vec!["ghost".to_string()],
        }
    );
}

#[test]
fn updater_empty_package_list_is_wrong_input() {
    let repology = FakeProbe {
        name: "repology",
        read: SourceRead::Ok,
    };
    assert!(UpdaterDiscovery::evaluate(&[], &[&repology], &[]).is_err());
}

#[test]
fn updater_empty_probe_list_is_wrong_input() {
    // No probes means no source can determine any package: a
    // sweep with nothing to probe is wrong input, like a sweep
    // with no packages — not a Partial verdict over an empty
    // source list.
    assert!(UpdaterDiscovery::evaluate(&["foo".to_string()], &[], &[]).is_err());
}

#[test]
fn updater_deliberate_skips_named_on_the_verdict() {
    let repology = FakeProbe {
        name: "repology",
        read: SourceRead::Ok,
    };
    let discovery = UpdaterDiscovery::evaluate(
        &["foo".to_string()],
        &[&repology],
        &["distrowatch".to_string()],
    )
    .unwrap();
    assert_eq!(
        discovery.verdict,
        CoverageVerdict::CompleteExceptDeliberate(vec!["distrowatch".to_string()])
    );
}

// -- Delta watch -------------------------------------------------

fn refset(pairs: &[(&str, &str)]) -> RefSet {
    RefSet {
        items: pairs
            .iter()
            .map(|(handle, state)| (handle.to_string(), state.to_string()))
            .collect(),
    }
}

#[test]
fn delta_nochange_stays_silent() {
    let stored = refset(&[("obs:1", "new"), ("obs:2", "review")]);
    let outcome = diff_delta(DeltaInput {
        stored_outgoing: stored.clone(),
        current_outgoing: LegRead::Complete(stored),
        stored_incoming: refset(&[]),
        current_incoming: Some(refset(&[])),
        stored_prs: refset(&[]),
        current_prs: Some(refset(&[])),
        ..DeltaInput::default()
    })
    .unwrap();
    assert!(!outcome.changed);
    assert!(outcome.lines.is_empty());
}

#[test]
fn delta_new_state_change_and_resolve() {
    let outcome = diff_delta(DeltaInput {
        stored_outgoing: refset(&[("obs:1", "new"), ("obs:2", "new")]),
        current_outgoing: LegRead::Complete(refset(&[("obs:1", "review"), ("obs:3", "new")])),
        stored_incoming: refset(&[("obs:10", "new")]),
        current_incoming: Some(refset(&[("obs:11", "new")])),
        stored_prs: refset(&[("gitea:a/b#1", "open")]),
        current_prs: Some(refset(&[])),
        ..DeltaInput::default()
    })
    .unwrap();
    assert!(outcome.changed);
    assert!(outcome.lines.contains(&DeltaLine::SrStateChange {
        id: "obs:1".to_string(),
        from: "new".to_string(),
        to: "review".to_string(),
    }));
    assert!(outcome.lines.contains(&DeltaLine::NewSr {
        id: "obs:3".to_string()
    }));
    assert!(outcome.lines.contains(&DeltaLine::ResolveSr {
        id: "obs:2".to_string()
    }));
    assert!(outcome.lines.contains(&DeltaLine::NewIncomingSr {
        id: "obs:11".to_string()
    }));
    assert!(outcome.lines.contains(&DeltaLine::ResolveIncomingSr {
        id: "obs:10".to_string()
    }));
    assert!(outcome.lines.contains(&DeltaLine::ResolvePr {
        reference: "gitea:a/b#1".to_string()
    }));
}

#[test]
fn delta_obs_leg_failure_hard_fails() {
    let outcome = diff_delta(DeltaInput {
        stored_outgoing: refset(&[("obs:1", "new")]),
        current_outgoing: LegRead::Failed,
        ..DeltaInput::default()
    });
    assert!(outcome.is_err());
}

#[test]
fn delta_leg_failure_never_fabricates_resolve() {
    let outcome = diff_delta(DeltaInput {
        stored_outgoing: refset(&[("obs:1", "new")]),
        current_outgoing: LegRead::Complete(refset(&[("obs:1", "new")])),
        stored_incoming: refset(&[("obs:10", "new")]),
        current_incoming: None,
        stored_prs: refset(&[("gitea:a/b#1", "open")]),
        current_prs: None,
        ..DeltaInput::default()
    })
    .unwrap();
    assert!(!outcome.changed);
    assert!(outcome.lines.is_empty());
    assert_eq!(outcome.skipped_legs, vec!["incoming", "gitea"]);
    assert!(outcome.warnings.iter().any(|w| w.contains("incoming")));
}

#[test]
fn delta_full_page_skips_the_leg() {
    let mut current = BTreeMap::new();
    for id in 1..=250 {
        current.insert(format!("obs:{id}"), "new".to_string());
    }
    let outcome = diff_delta(DeltaInput {
        stored_outgoing: refset(&[]),
        current_outgoing: LegRead::Complete(refset(&[])),
        stored_incoming: refset(&[]),
        current_incoming: Some(RefSet { items: current }),
        stored_prs: refset(&[]),
        current_prs: Some(refset(&[])),
        ..DeltaInput::default()
    })
    .unwrap();
    assert!(outcome.skipped_legs.iter().any(|i| i == "incoming"));
    assert!(!outcome.lines.iter().any(|line| matches!(
        line,
        DeltaLine::NewIncomingSr { .. } | DeltaLine::ResolveIncomingSr { .. }
    )));
}

#[test]
fn delta_maintenance_aggregates() {
    let outcome = diff_delta(DeltaInput {
        stored_outgoing: refset(&[]),
        current_outgoing: LegRead::Complete(refset(&[])),
        stored_incoming: refset(&[("maintenance_incident:1", "new")]),
        current_incoming: Some(refset(&[
            ("maintenance_incident:1", "new"),
            ("maintenance_incident:2", "new"),
        ])),
        stored_prs: refset(&[]),
        current_prs: Some(refset(&[])),
        ..DeltaInput::default()
    })
    .unwrap();
    assert_eq!(
        outcome.lines,
        vec![DeltaLine::MaintenanceAggregate { new: 1, closed: 0 }]
    );
}

#[test]
fn delta_complete_empty_obs_read_drains_the_baseline() {
    // A complete empty read is a true drain: the stored SRs
    // resolve instead of erroring.
    let outcome = diff_delta(DeltaInput {
        stored_outgoing: refset(&[("obs:1", "new"), ("obs:2", "review")]),
        current_outgoing: LegRead::Complete(refset(&[])),
        stored_incoming: refset(&[]),
        current_incoming: Some(refset(&[])),
        stored_prs: refset(&[]),
        current_prs: Some(refset(&[])),
        ..DeltaInput::default()
    })
    .unwrap();
    assert!(outcome.changed);
    assert!(outcome.lines.contains(&DeltaLine::ResolveSr {
        id: "obs:1".to_string()
    }));
    assert!(outcome.lines.contains(&DeltaLine::ResolveSr {
        id: "obs:2".to_string()
    }));
}

#[test]
fn delta_truncated_obs_read_with_stored_outgoing_is_an_error() {
    // A truncated read is not proof nothing is active: with a
    // stored outgoing SR the resolve loop would fabricate a
    // RESOLVE for it, so the leg hard-fails instead.
    let error = diff_delta(DeltaInput {
        stored_outgoing: refset(&[("obs:1", "new")]),
        current_outgoing: LegRead::Truncated,
        stored_incoming: refset(&[]),
        current_incoming: Some(refset(&[])),
        stored_prs: refset(&[]),
        current_prs: Some(refset(&[])),
        ..DeltaInput::default()
    })
    .unwrap_err();
    assert!(error.0.contains("truncated"));
}

#[test]
fn delta_maintenance_turnover_at_equal_counts() {
    // Equal counts with different requests still turned over:
    // the aggregate counts come from the handle sets, not the
    // sizes, so a full turnover is not silent.
    let outcome = diff_delta(DeltaInput {
        stored_outgoing: refset(&[]),
        current_outgoing: LegRead::Complete(refset(&[])),
        stored_incoming: refset(&[
            ("maintenance_incident:1", "new"),
            ("maintenance_incident:2", "new"),
        ]),
        current_incoming: Some(refset(&[
            ("maintenance_incident:3", "new"),
            ("maintenance_incident:4", "new"),
        ])),
        stored_prs: refset(&[]),
        current_prs: Some(refset(&[])),
        ..DeltaInput::default()
    })
    .unwrap();
    assert_eq!(
        outcome.lines,
        vec![DeltaLine::MaintenanceAggregate { new: 2, closed: 2 }]
    );
}

#[test]
fn delta_empty_obs_read_with_empty_baseline_is_fine() {
    // Nothing stored, nothing current: no RESOLVE is possible,
    // so the empty read is not an error.
    let outcome = diff_delta(DeltaInput {
        stored_outgoing: refset(&[]),
        current_outgoing: LegRead::Complete(refset(&[])),
        stored_incoming: refset(&[]),
        current_incoming: Some(refset(&[])),
        stored_prs: refset(&[]),
        current_prs: Some(refset(&[])),
        ..DeltaInput::default()
    })
    .unwrap();
    assert!(!outcome.changed);
    assert!(outcome.lines.is_empty());
}

// -- Status view -------------------------------------------------

#[test]
fn status_declines_first_and_cap_disclosed() {
    let mut summaries = Vec::new();
    for id in 1..=45 {
        summaries.push(summary(
            PullRequestRef::Obs(id),
            "alice",
            PullRequestStatus::Open,
        ));
    }
    summaries.push(summary(
        PullRequestRef::Obs(100),
        "alice",
        PullRequestStatus::Declined,
    ));
    let source = FakeSource::new(vec![]);
    let heads = FakeHeads::new();
    let view = status_view(&source, &heads, summaries, StatusOpts::default());
    assert_eq!(view.total, 46);
    assert_eq!(view.shown, 40);
    assert!(view.truncated);
    assert!(view.warnings.iter().any(|w| w.contains("40 of 46 shown")));
    assert_eq!(view.rows[0].status, PullRequestStatus::Declined);
}

#[test]
fn status_declines_capped_so_open_rows_survive() {
    // 30 declines plus 30 open rows at the default limit of
    // 40: declines are capped at half the limit, so open rows
    // always get at least half the view.
    let mut summaries = Vec::new();
    for id in 1..=30 {
        summaries.push(summary(
            PullRequestRef::Obs(id),
            "alice",
            PullRequestStatus::Declined,
        ));
    }
    for id in 31..=60 {
        summaries.push(summary(
            PullRequestRef::Obs(id),
            "alice",
            PullRequestStatus::Open,
        ));
    }
    let source = FakeSource::new(vec![]);
    let heads = FakeHeads::new();
    let view = status_view(&source, &heads, summaries, StatusOpts::default());
    assert_eq!(view.total, 60);
    assert_eq!(view.shown, 40);
    assert!(view.truncated);
    assert_eq!(
        view.rows.iter().filter(|r| is_decline(r.status)).count(),
        20
    );
    assert!(
        view.rows
            .iter()
            .any(|r| r.status == PullRequestStatus::Open)
    );
}

#[test]
fn status_declines_backfill_when_open_rows_are_short() {
    // 35 declines + 10 open at the default limit of 40: the
    // decline cap takes 20, the open rows take 10, and the 10
    // leftover slots backfill from the capped-out declines
    // instead of leaving the view at 30.
    let mut summaries = Vec::new();
    for id in 1..=35 {
        summaries.push(summary(
            PullRequestRef::Obs(id),
            "alice",
            PullRequestStatus::Declined,
        ));
    }
    for id in 36..=45 {
        summaries.push(summary(
            PullRequestRef::Obs(id),
            "alice",
            PullRequestStatus::Open,
        ));
    }
    let source = FakeSource::new(vec![]);
    let heads = FakeHeads::new();
    let view = status_view(&source, &heads, summaries, StatusOpts::default());
    assert_eq!(view.total, 45);
    assert_eq!(view.shown, 40);
    assert!(view.truncated);
    assert_eq!(
        view.rows.iter().filter(|r| is_decline(r.status)).count(),
        30
    );
    assert_eq!(
        view.rows
            .iter()
            .filter(|r| r.status == PullRequestStatus::Open)
            .count(),
        10
    );
}

#[test]
fn status_limit_one_still_shows_a_decline() {
    // A limit of 1 yields decline_cap 0 without the clamp, so
    // a declines-only view reads empty.
    let summaries = vec![summary(
        PullRequestRef::Obs(1),
        "alice",
        PullRequestStatus::Declined,
    )];
    let source = FakeSource::new(vec![]);
    let heads = FakeHeads::new();
    let view = status_view(
        &source,
        &heads,
        summaries,
        StatusOpts {
            row_limit: Some(1),
            ..StatusOpts::default()
        },
    );
    assert_eq!(view.shown, 1);
    assert_eq!(view.rows[0].status, PullRequestStatus::Declined);
}

#[test]
fn status_closed_rows_sort_first_and_survive_the_cap() {
    // A Gitea closed-not-merged row is decline-like: it sorts
    // first and survives the row cap like an OBS decline.
    let mut summaries = Vec::new();
    for id in 1..=45 {
        summaries.push(summary(
            PullRequestRef::Obs(id),
            "alice",
            PullRequestStatus::Open,
        ));
    }
    summaries.push(summary(
        PullRequestRef::Obs(100),
        "alice",
        PullRequestStatus::Closed,
    ));
    let source = FakeSource::new(vec![]);
    let heads = FakeHeads::new();
    let view = status_view(&source, &heads, summaries, StatusOpts::default());
    assert_eq!(view.total, 46);
    assert_eq!(view.shown, 40);
    assert!(view.truncated);
    assert_eq!(view.rows[0].status, PullRequestStatus::Closed);
}

#[test]
fn status_default_budget_covers_five_rows() {
    // Five rows at three lookups each need 15 detail lookups:
    // the default budget (100) covers them all, so every row
    // gets its STALE check. A hardcoded budget of 10 would
    // leave the last rows unchecked.
    let mut source = FakeSource::new(vec![]);
    let mut heads = FakeHeads::new();
    heads.current.insert(
        "home:alice/foo".to_string(),
        "0123456789abcdef0123456789abcdef".to_string(),
    );
    heads.files.insert(
        "home:alice/foo@3".to_string(),
        [("foo.spec".to_string(), Some("md5-old".to_string()))]
            .into_iter()
            .collect(),
    );
    heads.files.insert(
        "home:alice/foo@current".to_string(),
        [("foo.spec".to_string(), Some("md5-new".to_string()))]
            .into_iter()
            .collect(),
    );
    let make_summaries = || {
        (1..=5)
            .map(|id| summary(PullRequestRef::Obs(id), "alice", PullRequestStatus::Open))
            .collect::<Vec<_>>()
    };
    for id in 1..=5 {
        let reference = PullRequestRef::Obs(id);
        let pr = pull_request(reference, "alice", vec![], Some("3"));
        source = source.with_show(&format!("obs:{id}"), Ok(pr));
    }
    let view = status_view(&source, &heads, make_summaries(), StatusOpts::default());
    assert_eq!(view.rows.len(), 5);
    assert!(
        view.rows
            .iter()
            .all(|row| matches!(row.stale, StaleState::Stale { .. }))
    );
    let capped = status_view(
        &source,
        &heads,
        make_summaries(),
        StatusOpts {
            max_detail_lookups: 10,
            ..StatusOpts::default()
        },
    );
    assert!(
        !capped
            .rows
            .iter()
            .all(|row| matches!(row.stale, StaleState::Stale { .. }))
    );
}

#[test]
fn status_stale_detection_with_file_comparison() {
    let mut source = FakeSource::new(vec![]);
    let mut heads = FakeHeads::new();
    let reference = PullRequestRef::Obs(5);
    let pr = pull_request(reference.clone(), "alice", vec![], Some("3"));
    source = source.with_show("obs:5", Ok(pr));
    heads.current.insert(
        "home:alice/foo".to_string(),
        "0123456789abcdef0123456789abcdef".to_string(),
    );
    // Files differ between the pinned rev and current.
    heads.files.insert(
        "home:alice/foo@3".to_string(),
        [("foo.spec".to_string(), Some("md5-old".to_string()))]
            .into_iter()
            .collect(),
    );
    heads.files.insert(
        "home:alice/foo@current".to_string(),
        [("foo.spec".to_string(), Some("md5-new".to_string()))]
            .into_iter()
            .collect(),
    );
    let view = status_view(
        &source,
        &heads,
        vec![summary(reference, "alice", PullRequestStatus::Open)],
        StatusOpts::default(),
    );
    assert_eq!(view.rows.len(), 1);
    assert!(matches!(view.rows[0].stale, StaleState::Stale { .. }));
    assert!(view.rows[0].note.contains("refile"));
}

#[test]
fn status_detail_failure_is_a_failure_not_a_warning() {
    // A STALE check that cannot run makes the view partial:
    // it lands in `failures` (the verdict degrades), while
    // the row-cap cut stays a warning. An error text that
    // happens to contain "row limit" is still a failure.
    let mut source = FakeSource::new(vec![]);
    let heads = FakeHeads::new();
    let reference = PullRequestRef::Obs(7);
    source = source.with_show(
        "obs:7",
        Err(geectl_error("row limit exceeded on detail read")),
    );
    let view = status_view(
        &source,
        &heads,
        vec![summary(reference, "alice", PullRequestStatus::Open)],
        StatusOpts::default(),
    );
    assert_eq!(view.failures.len(), 1, "view was: {view:?}");
    assert!(
        view.failures[0].contains("detail fetch failed"),
        "view was: {view:?}"
    );
    assert!(view.warnings.is_empty(), "view was: {view:?}");
    // Truncation alone: warning, no failure.
    let capped = status_view(
        &FakeSource::new(vec![]),
        &heads,
        vec![
            summary(PullRequestRef::Obs(1), "alice", PullRequestStatus::Declined),
            summary(PullRequestRef::Obs(2), "alice", PullRequestStatus::Declined),
        ],
        StatusOpts {
            row_limit: Some(1),
            ..StatusOpts::default()
        },
    );
    assert!(capped.truncated);
    assert!(!capped.warnings.is_empty(), "view was: {capped:?}");
    assert!(capped.failures.is_empty(), "view was: {capped:?}");
}

#[test]
fn status_declines_do_not_burn_the_detail_budget() {
    // A decline plus one stale open row with a budget of 3
    // lookups: the decline reads NotChecked without spending
    // a lookup, so the open row still gets its STALE check.
    // Without the skip, the decline would burn the budget
    // and the open row would read "detail budget reached".
    let mut source = FakeSource::new(vec![]);
    let mut heads = FakeHeads::new();
    heads.current.insert(
        "home:alice/foo".to_string(),
        "0123456789abcdef0123456789abcdef".to_string(),
    );
    heads.files.insert(
        "home:alice/foo@3".to_string(),
        [("foo.spec".to_string(), Some("md5-old".to_string()))]
            .into_iter()
            .collect(),
    );
    heads.files.insert(
        "home:alice/foo@current".to_string(),
        [("foo.spec".to_string(), Some("md5-new".to_string()))]
            .into_iter()
            .collect(),
    );
    let reference = PullRequestRef::Obs(2);
    let pr = pull_request(reference.clone(), "alice", vec![], Some("3"));
    source = source.with_show("obs:2", Ok(pr));
    let summaries = vec![
        summary(PullRequestRef::Obs(1), "alice", PullRequestStatus::Declined),
        summary(reference, "alice", PullRequestStatus::Open),
    ];
    let view = status_view(
        &source,
        &heads,
        summaries,
        StatusOpts {
            max_detail_lookups: 3,
            ..StatusOpts::default()
        },
    );
    assert_eq!(view.rows.len(), 2);
    // Declines sort first.
    assert_eq!(view.rows[0].status, PullRequestStatus::Declined);
    assert!(matches!(view.rows[0].stale, StaleState::NotChecked { .. }));
    assert!(matches!(view.rows[1].stale, StaleState::Stale { .. }));
}

#[test]
fn status_stale_never_runs_on_rows_the_cap_hides() {
    // 45 open rows at the default limit of 40: the cap hides
    // the last 5 in server order. STALE is detail work, so it
    // runs only for the 40 shown rows — the hidden rows are
    // never fetched, even though their details exist.
    // Running the check for every summary before the cap
    // would burn the budget on rows the view never shows.
    let mut source = FakeSource::new(vec![]);
    let heads = FakeHeads::new();
    let mut summaries = Vec::new();
    for id in 1..=45 {
        let reference = PullRequestRef::Obs(id);
        let pr = pull_request(reference.clone(), "alice", vec![], Some("3"));
        source = source.with_show(&format!("obs:{id}"), Ok(pr));
        summaries.push(summary(reference, "alice", PullRequestStatus::Open));
    }
    let view = status_view(&source, &heads, summaries, StatusOpts::default());
    assert_eq!(view.total, 45);
    assert_eq!(view.shown, 40);
    assert!(view.truncated);
    let shown = source.shown();
    assert_eq!(shown.len(), 40);
    for id in 41..=45 {
        assert!(
            !shown.contains(&format!("obs:{id}")),
            "hidden row obs:{id} was fetched"
        );
    }
}

#[test]
fn status_stale_check_fetches_the_current_listing_once() {
    // The current listing serves both the revision guard and
    // the file comparison: one detail fetch (the PR), one
    // current listing, one pinned listing — three lookups, not
    // four. A budget of three completes the check.
    let mut source = FakeSource::new(vec![]);
    let mut heads = FakeHeads::new();
    let reference = PullRequestRef::Obs(5);
    let pr = pull_request(reference.clone(), "alice", vec![], Some("3"));
    source = source.with_show("obs:5", Ok(pr));
    heads.current.insert(
        "home:alice/foo".to_string(),
        "0123456789abcdef0123456789abcdef".to_string(),
    );
    heads.files.insert(
        "home:alice/foo@3".to_string(),
        [("foo.spec".to_string(), Some("md5-old".to_string()))]
            .into_iter()
            .collect(),
    );
    heads.files.insert(
        "home:alice/foo@current".to_string(),
        [("foo.spec".to_string(), Some("md5-new".to_string()))]
            .into_iter()
            .collect(),
    );
    let view = status_view(
        &source,
        &heads,
        vec![summary(reference, "alice", PullRequestStatus::Open)],
        StatusOpts {
            row_limit: Some(40),
            max_detail_lookups: 3,
            detail_deadline: std::time::Instant::now()
                + std::time::Duration::from_secs(STATUS_DETAIL_DEADLINE_SECS),
        },
    );
    assert_eq!(view.rows.len(), 1);
    assert!(matches!(view.rows[0].stale, StaleState::Stale { .. }));
}

#[test]
fn status_same_files_are_fresh_with_numeric_pin() {
    // The pinned revision is numeric in the common case while the
    // current read is the expanded srcmd5: the two are never
    // string-compared, so Fresh here comes from the file
    // comparison alone — identical files, no content change.
    let mut source = FakeSource::new(vec![]);
    let mut heads = FakeHeads::new();
    let reference = PullRequestRef::Obs(6);
    let pr = pull_request(reference.clone(), "alice", vec![], Some("3"));
    source = source.with_show("obs:6", Ok(pr));
    heads.current.insert(
        "home:alice/foo".to_string(),
        "0123456789abcdef0123456789abcdef".to_string(),
    );
    heads.files.insert(
        "home:alice/foo@3".to_string(),
        [("foo.spec".to_string(), Some("md5-same".to_string()))]
            .into_iter()
            .collect(),
    );
    heads.files.insert(
        "home:alice/foo@current".to_string(),
        [("foo.spec".to_string(), Some("md5-same".to_string()))]
            .into_iter()
            .collect(),
    );
    let view = status_view(
        &source,
        &heads,
        vec![summary(reference, "alice", PullRequestStatus::Open)],
        StatusOpts::default(),
    );
    assert_eq!(view.rows[0].stale, StaleState::Fresh);
}

#[test]
fn status_md5_less_file_participates_in_the_comparison() {
    // A file added without an md5 is present, not invisible: the
    // comparison sees it and the source reads STALE.
    let mut source = FakeSource::new(vec![]);
    let mut heads = FakeHeads::new();
    let reference = PullRequestRef::Obs(10);
    let pr = pull_request(reference.clone(), "alice", vec![], Some("3"));
    source = source.with_show("obs:10", Ok(pr));
    heads.current.insert(
        "home:alice/foo".to_string(),
        "0123456789abcdef0123456789abcdef".to_string(),
    );
    heads.files.insert(
        "home:alice/foo@3".to_string(),
        [("foo.spec".to_string(), Some("md5-old".to_string()))]
            .into_iter()
            .collect(),
    );
    heads.files.insert(
        "home:alice/foo@current".to_string(),
        [
            ("foo.spec".to_string(), Some("md5-old".to_string())),
            ("newfile".to_string(), None),
        ]
        .into_iter()
        .collect(),
    );
    let view = status_view(
        &source,
        &heads,
        vec![summary(reference, "alice", PullRequestStatus::Open)],
        StatusOpts::default(),
    );
    assert!(matches!(view.rows[0].stale, StaleState::Stale { .. }));
}

#[test]
fn status_no_pinned_revision_not_checked() {
    let mut source = FakeSource::new(vec![]);
    let reference = PullRequestRef::Obs(7);
    let pr = pull_request(reference.clone(), "alice", vec![], None);
    source = source.with_show("obs:7", Ok(pr));
    let heads = FakeHeads::new();
    let view = status_view(
        &source,
        &heads,
        vec![summary(reference, "alice", PullRequestStatus::Open)],
        StatusOpts::default(),
    );
    assert!(matches!(view.rows[0].stale, StaleState::NotChecked { .. }));
}

#[test]
fn status_multi_action_not_checked() {
    let mut source = FakeSource::new(vec![]);
    let reference = PullRequestRef::Obs(8);
    let mut item = summary(reference.clone(), "alice", PullRequestStatus::Open);
    item.action_count = 2;
    let pr = pull_request(reference.clone(), "alice", vec![], Some("aaa"));
    source = source.with_show("obs:8", Ok(pr));
    let heads = FakeHeads::new();
    let view = status_view(&source, &heads, vec![item], StatusOpts::default());
    assert!(matches!(view.rows[0].stale, StaleState::NotChecked { .. }));
}

#[test]
fn status_detail_action_count_is_rechecked() {
    // The summary's count gated the fetch; the detail's count
    // decides: a request that grew a second action between the
    // list and the fetch is not checked either.
    let mut source = FakeSource::new(vec![]);
    let reference = PullRequestRef::Obs(14);
    let mut pr = pull_request(reference.clone(), "alice", vec![], Some("aaa"));
    pr.action_count = 2;
    source = source.with_show("obs:14", Ok(pr));
    let heads = FakeHeads::new();
    let view = status_view(
        &source,
        &heads,
        vec![summary(reference, "alice", PullRequestStatus::Open)],
        StatusOpts::default(),
    );
    assert!(matches!(view.rows[0].stale, StaleState::NotChecked { .. }));
}

#[test]
fn status_detail_budget_reached() {
    let mut source = FakeSource::new(vec![]);
    let reference = PullRequestRef::Obs(9);
    let pr = pull_request(reference.clone(), "alice", vec![], Some("aaa"));
    source = source.with_show("obs:9", Ok(pr));
    let heads = FakeHeads::new();
    let view = status_view(
        &source,
        &heads,
        vec![summary(reference, "alice", PullRequestStatus::Open)],
        StatusOpts {
            row_limit: Some(40),
            max_detail_lookups: 0,
            detail_deadline: std::time::Instant::now()
                + std::time::Duration::from_secs(STATUS_DETAIL_DEADLINE_SECS),
        },
    );
    assert!(matches!(view.rows[0].stale, StaleState::NotChecked { .. }));
    assert!(view.rows[0].note.contains("detail budget reached"));
}

#[test]
fn status_detail_deadline_reached() {
    let mut source = FakeSource::new(vec![]);
    let reference = PullRequestRef::Obs(9);
    let pr = pull_request(reference.clone(), "alice", vec![], Some("aaa"));
    source = source.with_show("obs:9", Ok(pr));
    let heads = FakeHeads::new();
    let view = status_view(
        &source,
        &heads,
        vec![summary(reference, "alice", PullRequestStatus::Open)],
        StatusOpts {
            row_limit: Some(40),
            max_detail_lookups: 100,
            detail_deadline: std::time::Instant::now(),
        },
    );
    assert!(matches!(view.rows[0].stale, StaleState::NotChecked { .. }));
    assert!(view.rows[0].note.contains("detail deadline reached"));
}

#[test]
fn status_view_huge_detail_deadline_does_not_panic() {
    // The deadline is a caller-built `Instant`: a far-future
    // one (a century out, no practical deadline) renders
    // normally — `status_view` itself does no deadline
    // arithmetic that could overflow or round past it.
    let source = FakeSource::new(vec![]);
    let heads = FakeHeads::new();
    let view = status_view(
        &source,
        &heads,
        vec![],
        StatusOpts {
            row_limit: Some(40),
            max_detail_lookups: 100,
            detail_deadline: std::time::Instant::now()
                + std::time::Duration::from_secs(3600 * 24 * 365 * 100),
        },
    );
    assert_eq!(view.total, 0);
    assert_eq!(view.shown, 0);
}

// -- Dispatch gate -----------------------------------------------

fn gate_input() -> GateInput {
    GateInput {
        package: "foo".to_string(),
        devel_scmsync: Some(true),
        ..GateInput::default()
    }
}

#[test]
fn gate_precedence_stop_over_incoming_over_landed_over_forward() {
    // STOP beats INCOMING.
    let mut input = gate_input();
    input.outgoing = vec!["obs:1".to_string()];
    input.contributor_incoming = vec!["obs:2".to_string()];
    assert_eq!(dispatch_gate(input).unwrap().kind, GateKind::Stop);
    // INCOMING beats landed-STOP.
    let mut input = gate_input();
    input.contributor_incoming = vec!["obs:2".to_string()];
    input.landed = true;
    assert_eq!(dispatch_gate(input).unwrap().kind, GateKind::Incoming);
    // Landed-STOP beats FORWARD.
    let mut input = gate_input();
    input.landed = true;
    input.stranded_forward = true;
    assert_eq!(dispatch_gate(input).unwrap().kind, GateKind::LandedStop);
    // FORWARD beats PROCEED.
    let mut input = gate_input();
    input.stranded_forward = true;
    assert_eq!(dispatch_gate(input).unwrap().kind, GateKind::Forward);
    // Nothing in flight: PROCEED.
    assert_eq!(dispatch_gate(gate_input()).unwrap().kind, GateKind::Proceed);
}

#[test]
fn gate_foreign_in_flight_stops() {
    let mut input = gate_input();
    input.foreign_in_flight = vec!["obs:3".to_string()];
    assert_eq!(dispatch_gate(input).unwrap().kind, GateKind::Stop);
}

#[test]
fn gate_cannot_read_inputs_fails_closed() {
    let mut input = gate_input();
    input.devel_scmsync = None;
    assert_eq!(dispatch_gate(input).unwrap().kind, GateKind::CheckFailed);
    let mut input = gate_input();
    input.reviewer_role = ReviewerRoleRead::Unknown("timeout".to_string());
    assert_eq!(dispatch_gate(input).unwrap().kind, GateKind::CheckFailed);
    let mut input = gate_input();
    input.input_errors = vec!["devel spec Version check failed".to_string()];
    assert_eq!(dispatch_gate(input).unwrap().kind, GateKind::CheckFailed);
}

#[test]
fn gate_usage_errors_are_errors() {
    let input = GateInput::default();
    assert!(dispatch_gate(input).is_err());
    let mut input = gate_input();
    input.devel_scmsync = Some(false);
    input.own_prs = vec!["gitea:a/b#1".to_string()];
    assert!(dispatch_gate(input).is_err());
}

#[test]
fn note_auth_rejections_classifies_legs_not_forge_text() {
    let _ = crate::error::take_auth_rejection();
    let mut discovery = ReviewerDiscovery::default();
    // Forge-influenced text carrying a marker phrase is not
    // a credential rejection: it must not trip the breaker.
    discovery.warnings.push(
        "WARNING: github reviewer-discovery leg truncated on token rejected.example".to_string(),
    );
    discovery.unknown_items.push(UnknownItem {
        handle: "token rejected".to_string(),
        target: "group/project".to_string(),
        reason: "detail reference mismatch: listed auth rejected".to_string(),
    });
    discovery.note_auth_rejections();
    assert!(!crate::error::auth_rejection_noted());
    // A leg failure carrying the marker still trips it.
    discovery.obs_leg = LegOutcome::Unknown("authentication rejected: bad key".to_string());
    discovery.note_auth_rejections();
    assert!(crate::error::auth_rejection_noted());
    let _ = crate::error::take_auth_rejection();
}

#[test]
fn gate_reviewer_role_notice_does_not_change_verdict() {
    let mut input = gate_input();
    input.reviewer_role = ReviewerRoleRead::Present("reviewer on devel:foo/foo".to_string());
    let verdict = dispatch_gate(input).unwrap();
    assert_eq!(verdict.kind, GateKind::Proceed);
    assert_eq!(verdict.notices.len(), 1);
    assert!(verdict.notices[0].contains("do not commit directly"));
}
