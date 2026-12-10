//! The live unified status view (issue #40, component 4, from
//! `sr-status.py`): open OBS submit requests and Gitea pull
//! requests across all configured instances, declines first, with
//! STALE checks on the OBS rows.
//!
//! The view is live, never store-read: it searches the forges on
//! every run, so a stale store cannot present an old request as
//! open. The row cap keeps all declines and drops excess
//! non-decline rows, announcing the cut (`N of M shown`) — the
//! script's `--limit 40` is the default `--limit`, and the cap is
//! disclosed, never silent. A failed search leg warns loudly and
//! the view shows the leg that worked. Two deadlines bound the
//! view: each search leg carries the search deadline (past it the
//! leg fails as `search deadline reached`, like any other failed
//! leg), and the detail phase carries the detail deadline, which
//! gates only the per-item lookups (the detail budget).
//! STALE is not checked for multi-action requests or requests
//! pinning no revision — those rows read "not checked" with the
//! reason.

use std::sync::{mpsc, Arc};
use std::time::Duration;

use crate::discovery::{
    status_view, SourceHead, SourceListing, StaleState, StatusOpts, STATUS_DETAIL_DEADLINE_SECS,
};
use crate::notify::strip_newlines;
use crate::review_queue::{
    enumerate_instances, instance_clients, target_package, Instance, InstanceScan,
};
use geectl::error::{ErrorKind, GeectlError};
use geectl::pull_request::{
    PullRequestBackend, PullRequestClient, PullRequestSearch, PullRequestSearchResult,
    PullRequestStatus, PullRequestSummary,
};

/// Source-head reads for an instance with no OBS arm: every read
/// fails, so STALE checks read "not checked" instead of inventing
/// a file comparison.
struct NoHeads;

impl SourceHead for NoHeads {
    fn files_at(
        &self,
        _project: &str,
        _package: &str,
        _rev: Option<&str>,
    ) -> Result<SourceListing, GeectlError> {
        Err(GeectlError::new(
            ErrorKind::ServerError,
            "no OBS arm on this instance: source files unavailable",
        ))
    }
}

/// Render the live status view over all configured instances.
///
/// `packages` scopes the rows to those packages (by target
/// package, both backends); `None` shows everything. `limit` is
/// the row cap per instance (0 = uncapped). The rendered view goes
/// to stdout; progress and leg failures go to stderr, and leg
/// failures also warn in the view itself, so a total failure never
/// reads as a bare `0 row(s)` with exit 0. With no scannable
/// instances the view is a single `no scannable instances` line,
/// never empty output.
/// The default wall-clock bound on one status search leg (one
/// instance, one backend): past it the leg fails as `search
/// deadline reached` and warns in the view, like any other failed
/// leg. The same 80 s as the detail deadline: a leg that cannot
/// answer in the time the detail phase gets is a stalled forge,
/// not a slow one. The bound is per leg, not per view — geectl
/// bounds each HTTP request, but the leg is many requests
/// (paginated search, one read-back per item), so only a
/// leg-level deadline bounds it.
pub const STATUS_SEARCH_DEADLINE_SECS: u64 = STATUS_DETAIL_DEADLINE_SECS;

/// Run one search leg (one instance, one backend) with a
/// wall-clock deadline: past it the leg fails as `search deadline
/// reached`, and the caller warns in the view exactly like any
/// other failed leg.
///
/// The search is one opaque blocking call (`PullRequestClient::search`
/// paginates and reads each item back, and geectl bounds each HTTP
/// request, not the leg), so the deadline needs a thread: the leg
/// runs on a worker thread built from the shared HTTP client, and
/// the caller waits on the channel only up to the deadline. The
/// client travels as an `Arc` because the thread needs owned data
/// — the geectl clients borrow the HTTP client, and a borrowed
/// client cannot cross into a spawned thread.
///
/// On expiry the worker thread keeps running detached until its
/// search returns (a blocked read cannot be interrupted); the view
/// never waits for it. A thread that ends without sending (a panic
/// in the search) fails the leg as an internal error instead of
/// hanging the view.
fn search_leg_with_deadline(
    http: &Arc<dyn geectl::http::HttpClient + Send + Sync>,
    instance: &Instance,
    query: &PullRequestSearch,
    deadline: Duration,
) -> Result<PullRequestSearchResult, GeectlError> {
    let (tx, rx) = mpsc::channel();
    let http = Arc::clone(http);
    let instance = instance.clone();
    let query = query.clone();
    std::thread::spawn(move || {
        let clients = instance_clients(&*http, &instance);
        let client = PullRequestClient::new(clients.obs.as_ref(), clients.gitea.as_ref());
        let _ = tx.send(client.search(&query));
    });
    match rx.recv_timeout(deadline) {
        Ok(result) => result,
        Err(mpsc::RecvTimeoutError::Timeout) => Err(GeectlError::new(
            ErrorKind::Timeout,
            "search deadline reached",
        )),
        Err(mpsc::RecvTimeoutError::Disconnected) => Err(GeectlError::new(
            ErrorKind::InternalError,
            "search thread ended without a result",
        )),
    }
}

pub fn run_status(
    geectl_http: Arc<dyn geectl::http::HttpClient + Send + Sync>,
    packages: Option<&[String]>,
    limit: usize,
) -> Result<String, String> {
    let scan = enumerate_instances().map_err(|e| format!("cannot enumerate instances: {e}"))?;
    run_status_on(geectl_http, packages, limit, &scan)
}

/// Render the live status view over a pre-enumerated instance
/// scan: the same view `run_status` renders, with the instance
/// enumeration injected so tests drive it with a canned scan
/// instead of the machine's real config. The search legs carry the
/// default search deadline; `run_status_on_with_search_deadline`
/// takes it explicitly.
pub fn run_status_on(
    geectl_http: Arc<dyn geectl::http::HttpClient + Send + Sync>,
    packages: Option<&[String]>,
    limit: usize,
    scan: &InstanceScan,
) -> Result<String, String> {
    run_status_on_with_search_deadline(
        geectl_http,
        packages,
        limit,
        scan,
        STATUS_SEARCH_DEADLINE_SECS,
    )
}

/// The `run_status_on` view with the search deadline explicit, in
/// seconds: tests pin a short deadline to prove a stalled leg
/// warns instead of stalling the view.
pub fn run_status_on_with_search_deadline(
    geectl_http: Arc<dyn geectl::http::HttpClient + Send + Sync>,
    packages: Option<&[String]>,
    limit: usize,
    scan: &InstanceScan,
    search_deadline_secs: u64,
) -> Result<String, String> {
    for (alias, reason) in &scan.unscannable {
        eprintln!(
            "status: instance {} unscannable: {}",
            strip_newlines(alias),
            strip_newlines(reason)
        );
    }
    let mut out = String::new();
    // Unscannable instances warn in the view itself, like search
    // failures: stderr alone vanishes when stdout is piped.
    for (alias, reason) in &scan.unscannable {
        out.push_str(&format!(
            "warning: instance {} unscannable: {}\n",
            strip_newlines(alias),
            strip_newlines(reason)
        ));
    }
    if scan.instances.is_empty() {
        // No scannable instance: say so instead of printing
        // nothing — empty output reads as a broken view.
        out.push_str("no scannable instances\n");
    }
    for instance in &scan.instances {
        let clients = instance_clients(&*geectl_http, instance);
        let obs = clients.obs;
        let gitea = clients.gitea;
        let obs_build_error = clients.obs_error;
        let gitea_build_error = clients.gitea_error;
        let client = PullRequestClient::new(obs.as_ref(), gitea.as_ref());
        let mut summaries: Vec<PullRequestSummary> = Vec::new();
        // Leg failures the view itself reports, after the rows:
        // a missing arm warns when the instance carries a credential
        // error for it, or when its client failed to build despite
        // credentials (a real misconfiguration — the expected
        // never-forwarded refusal carries no error and stays
        // silent), and a failed search warns so a total failure
        // never renders as a bare `0 row(s)` with exit 0.
        let mut warnings: Vec<String> = Vec::new();
        for backend in [PullRequestBackend::Obs, PullRequestBackend::Gitea] {
            if match backend {
                PullRequestBackend::Obs => obs.is_none(),
                PullRequestBackend::Gitea => gitea.is_none(),
            } {
                // A credential error and a build error are the same
                // warning: either way the arm is down for a reason
                // the operator must see.
                if let Some(error) = match backend {
                    PullRequestBackend::Obs => {
                        instance.obs_error.as_ref().or(obs_build_error.as_ref())
                    }
                    PullRequestBackend::Gitea => {
                        instance.gitea_error.as_ref().or(gitea_build_error.as_ref())
                    }
                } {
                    warnings.push(format!(
                        "{} {} arm unavailable: {error}",
                        instance.alias,
                        backend.as_str()
                    ));
                }
                continue;
            }
            // Each arm reads only the states it can produce:
            // OBS has no closed state (its declined requests
            // read as declined), and no Gitea pull request can
            // ever be declined — geectl's search rejects the
            // shared [Open, Declined, Closed] filter on both
            // arms, so the unscoped filter failed every leg and
            // the view showed nothing for a scannable instance.
            let states = match backend {
                PullRequestBackend::Obs => {
                    vec![PullRequestStatus::Open, PullRequestStatus::Declined]
                }
                PullRequestBackend::Gitea => {
                    vec![PullRequestStatus::Open, PullRequestStatus::Closed]
                }
            };
            match search_leg_with_deadline(
                &geectl_http,
                instance,
                &PullRequestSearch {
                    backend: Some(backend),
                    states,
                    ..PullRequestSearch::default()
                },
                Duration::from_secs(search_deadline_secs),
            ) {
                Ok(found) => {
                    for skipped in &found.skipped_items {
                        eprintln!(
                            "status: {} skipped search item {}: {}",
                            strip_newlines(&instance.alias),
                            strip_newlines(&skipped.reference.to_string()),
                            strip_newlines(&skipped.error)
                        );
                    }
                    if !found.skipped_items.is_empty() {
                        // Skipped items are invisible on stdout
                        // otherwise: a piped view would read as
                        // complete with silently fewer rows. A
                        // per-instance count warns in the view
                        // itself; the per-item lines stay on
                        // stderr above.
                        warnings.push(format!(
                            "{} {} skipped search items: {}",
                            instance.alias,
                            backend.as_str(),
                            found.skipped_items.len()
                        ));
                    }
                    summaries.extend(found.summaries);
                }
                Err(e) => {
                    // Name the failed leg without implying a
                    // fallback: a single-arm instance has no other
                    // leg to show.
                    let other_present = match backend {
                        PullRequestBackend::Obs => gitea.is_some(),
                        PullRequestBackend::Gitea => obs.is_some(),
                    };
                    let error = strip_newlines(&e.to_string());
                    if other_present {
                        eprintln!(
                            "status: {} {} search failed: {error}; showing the other leg only",
                            strip_newlines(&instance.alias),
                            backend.as_str()
                        );
                    } else {
                        eprintln!(
                            "status: {} {} search failed: {error}",
                            strip_newlines(&instance.alias),
                            backend.as_str()
                        );
                    }
                    warnings.push(format!(
                        "{} {} search failed: {error}",
                        instance.alias,
                        backend.as_str()
                    ));
                }
            }
        }
        if let Some(packages) = packages {
            summaries.retain(|summary| {
                target_package(&summary.target.repository)
                    .is_some_and(|package| packages.iter().any(|p| p == package))
            });
        }
        let total = summaries.len();
        let no_heads = NoHeads;
        let heads: &dyn SourceHead = match &obs {
            Some(obs) => obs,
            None => &no_heads,
        };
        let view = status_view(
            &client,
            heads,
            summaries,
            StatusOpts {
                row_limit: Some(limit),
                detail_deadline_secs: STATUS_DETAIL_DEADLINE_SECS,
                ..StatusOpts::default()
            },
        );
        if view.truncated {
            out.push_str(&format!(
                "== {} ({}): {} of {} shown\n",
                strip_newlines(&instance.alias),
                strip_newlines(&instance.url),
                view.shown,
                view.total
            ));
        } else {
            out.push_str(&format!(
                "== {} ({}): {} row(s)\n",
                strip_newlines(&instance.alias),
                strip_newlines(&instance.url),
                total
            ));
        }
        for row in &view.rows {
            // Fresh rows carry no STALE text: the stale segment is
            // omitted entirely, never rendered as an empty field
            // (which left a double space in the row).
            let stale = stale_string(&row.stale);
            let stale = if stale.is_empty() {
                String::new()
            } else {
                format!(" {stale}")
            };
            // Forge-controlled fields render stripped, never raw:
            // a newline in a reference, author, title, stale
            // reason, or note would forge rows in the operator
            // view (see `notify::strip_newlines`).
            let note = strip_newlines(&row.note);
            out.push_str(&format!(
                "{} {}{} {} \u{2014} {}{}\n",
                strip_newlines(&row.reference),
                row.status.as_str(),
                strip_newlines(&stale),
                strip_newlines(&row.author),
                strip_newlines(&row.title),
                if note.is_empty() {
                    String::new()
                } else {
                    format!(" [{note}]")
                }
            ));
        }
        // Error strings render stripped too: a multi-line search
        // or arm error would otherwise inject extra warning-styled
        // lines into the view.
        for warning in &view.warnings {
            out.push_str(&format!("warning: {}\n", strip_newlines(warning)));
        }
        for warning in &warnings {
            out.push_str(&format!("warning: {}\n", strip_newlines(warning)));
        }
    }
    Ok(out)
}

fn stale_string(stale: &StaleState) -> String {
    match stale {
        StaleState::Fresh => String::new(),
        StaleState::Stale { reason } => format!("STALE: {reason}"),
        StaleState::NotChecked { reason } => format!("STALE not checked: {reason}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::FakeHttpClient;
    use crate::review_queue::Instance;

    #[test]
    fn run_status_accepts_a_fake_http_client() {
        // The view takes any HTTP client, so tests can drive it
        // with a fake instead of the concrete Ureq client — and a
        // canned scan, so the test never reads the machine's real
        // config.
        let scan = InstanceScan {
            instances: Vec::new(),
            unscannable: Vec::new(),
        };
        let view = run_status_on(Arc::new(FakeHttpClient::new()), None, 40, &scan).unwrap();
        assert!(!view.is_empty());
    }

    #[test]
    fn run_status_call_site_budget_binds() {
        // Eleven OBS rows at three detail lookups each need 33
        // lookups: the call-site default budget (100) covers them
        // all, so every row gets its STALE check. The old hardcoded
        // budget of 10 left rows 4..11 unchecked with a
        // "(not fetched: detail budget reached)" note.
        let search_url = "https://api.opensuse.org/search/request?match=state%5B%40name%3D%27new%27%20or%20%40name%3D%27review%27%20or%20%40name%3D%27declined%27%5D";
        let mut http = FakeHttpClient::new();
        let mut collection = String::from("<collection matches=\"11\">");
        for id in 1..=11u64 {
            collection.push_str(&format!(
                "<request creator=\"alice\" id=\"{id}\">\
  <action type=\"submit\">\
    <source package=\"foo\" project=\"home:alice\" />\
    <target package=\"foo\" project=\"openSUSE:Factory\" />\
  </action>\
  <state name=\"review\" when=\"2010-12-27T01:36:29\" who=\"alice\" />\
</request>"
            ));
            let show = format!(
                "<request creator=\"alice\" id=\"{id}\">\
  <action type=\"submit\">\
    <source package=\"foo\" project=\"home:alice\" rev=\"3\" />\
    <target package=\"foo\" project=\"openSUSE:Factory\" />\
  </action>\
  <state name=\"review\" when=\"2010-12-27T01:36:29\" who=\"alice\" />\
</request>"
            );
            http = http.with(
                &format!("https://api.opensuse.org/request/{id}?withhistory=1"),
                &show,
            );
        }
        collection.push_str("</collection>");
        http = http
            .with(search_url, &collection)
            .with(
                "https://api.opensuse.org/public/source/home:alice/foo",
                "<directory name=\"foo\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"><entry name=\"foo.spec\" md5=\"md5-new\" size=\"10\" mtime=\"1700000000\"/></directory>",
            )
            .with(
                "https://api.opensuse.org/public/source/home:alice/foo?rev=3",
                "<directory name=\"foo\" srcmd5=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\"><entry name=\"foo.spec\" md5=\"md5-old\" size=\"10\" mtime=\"1600000000\"/></directory>",
            );
        let scan = InstanceScan {
            instances: vec![Instance {
                alias: "default".to_string(),
                url: "https://api.opensuse.org".to_string(),
                obs_credentials: Some(geectl::auth::Credentials::Basic {
                    username: "freshcrab".to_string(),
                    password: "p".to_string(),
                }),
                gitea_credentials: None,
                obs_error: None,
                gitea_error: None,
            }],
            unscannable: Vec::new(),
        };
        let view = run_status_on(Arc::new(http), None, 40, &scan).unwrap();
        assert!(view.contains("11 row(s)"), "view was: {view}");
        assert!(
            !view.contains("(not fetched: detail budget reached)"),
            "a row past the budget went unchecked; view was: {view}"
        );
        // "STALE" appears twice per row: the stale status and
        // the refile note.
        assert_eq!(
            view.matches("STALE").count(),
            22,
            "not every row got its STALE check; view was: {view}"
        );
    }

    #[test]
    fn run_status_strips_hostile_instance_alias_and_url() {
        // A hostile instance alias/url must not forge lines in the
        // view header: the header renders stripped, on one line.
        let scan = InstanceScan {
            instances: vec![Instance {
                alias: "bad\nalias".to_string(),
                url: "https://example.invalid\nforged".to_string(),
                obs_credentials: None,
                gitea_credentials: None,
                obs_error: None,
                gitea_error: None,
            }],
            unscannable: Vec::new(),
        };
        let http = FakeHttpClient::new();
        let view = run_status_on(Arc::new(http), None, 40, &scan).unwrap();
        assert_eq!(view.lines().count(), 1, "view was: {view}");
        assert!(
            view.contains("== badalias (https://example.invalidforged): 0 row(s)"),
            "view was: {view}"
        );
    }

    #[test]
    fn run_status_gitea_arm_renders_open_and_closed_rows() {
        // The Gitea arm of the per-backend split: [Open, Closed]
        // passes geectl's validate_states for the Gitea arm and
        // queries `state=all` with client-side exact filtering,
        // so the view shows both the open pull request and the
        // closed-not-merged one (a decline). The OBS arm is pinned
        // by run_status_call_site_budget_binds; without this pin a
        // future edit re-adding an unproducible state (e.g.
        // Declined) to the Gitea arm would fail only at runtime,
        // dropping every Gitea row from the view.
        let search_url = "https://src.opensuse.org/api/v1/repos/issues/search?type=pulls&state=all&page=1&limit=50";
        let open_122 = r#"{"number": 122, "user": {"login": "scarabeusiv"}, "title": "change_review_state", "body": "A test PR body.", "labels": [], "state": "open", "pull_request": {"merged": false, "draft": false}, "repository": {"full_name": "openSUSE/geectl"}}"#;
        let closed_123 = r#"{"number": 123, "user": {"login": "scarabeusiv"}, "title": "close_review_state", "body": "A test PR body.", "labels": [], "state": "closed", "pull_request": {"merged": false, "draft": false}, "repository": {"full_name": "openSUSE/geectl"}}"#;
        let pr_122 = r#"{"number": 122, "user": {"login": "scarabeusiv"}, "title": "change_review_state", "body": "A test PR body.", "labels": [{"name": "bug"}], "state": "open", "draft": false, "merged": false, "mergeable": true, "head": {"label": "scarabeusiv:change-review-state", "ref": "change-review-state", "sha": "e490820bfabf010f5f267335067a52757aca72af2f62b02e38dad0d43a50f7aa", "repo": {"full_name": "scarabeusiv/geectl"}}, "base": {"label": "main", "ref": "main", "sha": "e490820bfabf010f5f267335067a52757aca72af2f62b02e38dad0d43a50f7aa", "repo": {"full_name": "openSUSE/geectl"}}}"#;
        let pr_123 = r#"{"number": 123, "user": {"login": "scarabeusiv"}, "title": "close_review_state", "body": "A test PR body.", "labels": [{"name": "bug"}], "state": "closed", "draft": false, "merged": false, "mergeable": true, "head": {"label": "scarabeusiv:close-review-state", "ref": "close-review-state", "sha": "e490820bfabf010f5f267335067a52757aca72af2f62b02e38dad0d43a50f7aa", "repo": {"full_name": "scarabeusiv/geectl"}}, "base": {"label": "main", "ref": "main", "sha": "e490820bfabf010f5f267335067a52757aca72af2f62b02e38dad0d43a50f7aa", "repo": {"full_name": "openSUSE/geectl"}}}"#;
        let http = FakeHttpClient::new()
            .with(search_url, &format!("[{open_122}, {closed_123}]"))
            .with(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122",
                pr_122,
            )
            .with(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/123",
                pr_123,
            );
        let scan = InstanceScan {
            instances: vec![Instance {
                alias: "gitea".to_string(),
                url: "https://src.opensuse.org".to_string(),
                obs_credentials: None,
                gitea_credentials: Some(geectl::auth::Credentials::Bearer {
                    token: "test-token".to_string(),
                }),
                obs_error: None,
                gitea_error: None,
            }],
            unscannable: Vec::new(),
        };
        let view = run_status_on(Arc::new(http), None, 40, &scan).unwrap();
        assert!(view.contains("2 row(s)"), "view was: {view}");
        assert!(
            view.contains("gitea:openSUSE/geectl#122"),
            "view was: {view}"
        );
        assert!(
            view.contains("gitea:openSUSE/geectl#123"),
            "view was: {view}"
        );
        // The closed-not-merged row counts as a decline, so it
        // sorts first.
        assert!(
            view.find("gitea:openSUSE/geectl#123").unwrap()
                < view.find("gitea:openSUSE/geectl#122").unwrap(),
            "decline did not sort first; view was: {view}"
        );
    }

    /// An OBS-only instance with an empty search result: the
    /// missing Gitea arm is skipped silently (no credential error
    /// — the expected never-forwarded refusal), so the view is
    /// just `0 row(s)` with no warning.
    fn obs_only_scan(obs_error: Option<&str>, gitea_error: Option<&str>) -> InstanceScan {
        InstanceScan {
            instances: vec![Instance {
                alias: "default".to_string(),
                url: "https://api.opensuse.org".to_string(),
                obs_credentials: Some(geectl::auth::Credentials::Basic {
                    username: "freshcrab".to_string(),
                    password: "secret".to_string(),
                }),
                gitea_credentials: None,
                obs_error: obs_error.map(String::from),
                gitea_error: gitea_error.map(String::from),
            }],
            unscannable: Vec::new(),
        }
    }

    #[test]
    fn run_status_single_arm_instance_without_credential_error_warns_nothing() {
        let search_url = "https://api.opensuse.org/search/request?match=state%5B%40name%3D%27new%27%20or%20%40name%3D%27review%27%20or%20%40name%3D%27declined%27%5D";
        let http =
            FakeHttpClient::new().with(search_url, "<collection matches=\"0\"></collection>");
        let view = run_status_on(Arc::new(http), None, 40, &obs_only_scan(None, None)).unwrap();
        assert!(view.contains("0 row(s)"), "view was: {view}");
        assert!(!view.contains("warning:"), "view was: {view}");
    }

    #[test]
    fn run_status_missing_arm_with_credential_error_warns_in_the_view() {
        let search_url = "https://api.opensuse.org/search/request?match=state%5B%40name%3D%27new%27%20or%20%40name%3D%27review%27%20or%20%40name%3D%27declined%27%5D";
        let http =
            FakeHttpClient::new().with(search_url, "<collection matches=\"0\"></collection>");
        let view = run_status_on(
            Arc::new(http),
            None,
            40,
            &obs_only_scan(None, Some("gitea credentials half-configured")),
        )
        .unwrap();
        assert!(view.contains("0 row(s)"), "view was: {view}");
        assert!(
            view.contains(
                "warning: default gitea arm unavailable: gitea credentials half-configured"
            ),
            "view was: {view}"
        );
    }

    #[test]
    fn run_status_failed_search_warns_in_the_view() {
        // No canned search response: the OBS search fails, so the
        // view must say so on stdout — a bare `0 row(s)` with
        // exit 0 would read as an empty view, not a failed leg.
        let http = FakeHttpClient::new();
        let view = run_status_on(Arc::new(http), None, 40, &obs_only_scan(None, None)).unwrap();
        assert!(view.contains("0 row(s)"), "view was: {view}");
        assert!(
            view.contains("warning: default obs search failed:"),
            "view was: {view}"
        );
    }

    #[test]
    fn run_status_failed_client_construction_warns_in_the_view() {
        // Credentials are present but the instance URL is not a
        // bare http(s) URL, so the OBS client fails to build: the
        // view must warn instead of rendering a bare `0 row(s)`
        // with exit 0.
        let http = FakeHttpClient::new();
        let scan = InstanceScan {
            instances: vec![Instance {
                alias: "default".to_string(),
                url: "not a url".to_string(),
                obs_credentials: Some(geectl::auth::Credentials::Basic {
                    username: "freshcrab".to_string(),
                    password: "secret".to_string(),
                }),
                gitea_credentials: None,
                obs_error: None,
                gitea_error: None,
            }],
            unscannable: Vec::new(),
        };
        let view = run_status_on(Arc::new(http), None, 40, &scan).unwrap();
        assert!(view.contains("0 row(s)"), "view was: {view}");
        assert!(
            view.contains("warning: default obs arm unavailable:"),
            "view was: {view}"
        );
    }

    #[test]
    fn run_status_newlines_in_forge_fields_render_single_line() {
        // A newline in a forge-controlled title or author must not
        // forge a row: the row renders on one line, newlines stripped.
        let search_url = "https://src.opensuse.org/api/v1/repos/issues/search?type=pulls&state=all&page=1&limit=50";
        let open_122 = r#"{"number": 122, "user": {"login": "scarabeusiv\nforged"}, "title": "line1\nline2", "body": "A test PR body.", "labels": [], "state": "open", "pull_request": {"merged": false, "draft": false}, "repository": {"full_name": "openSUSE/geectl"}}"#;
        let pr_122 = r#"{"number": 122, "user": {"login": "scarabeusiv\nforged"}, "title": "line1\nline2", "body": "A test PR body.", "labels": [{"name": "bug"}], "state": "open", "draft": false, "merged": false, "mergeable": true, "head": {"label": "scarabeusiv:change-review-state", "ref": "change-review-state", "sha": "e490820bfabf010f5f267335067a52757aca72af2f62b02e38dad0d43a50f7aa", "repo": {"full_name": "scarabeusiv/geectl"}}, "base": {"label": "main", "ref": "main", "sha": "e490820bfabf010f5f267335067a52757aca72af2f62b02e38dad0d43a50f7aa", "repo": {"full_name": "openSUSE/geectl"}}}"#;
        let http = FakeHttpClient::new()
            .with(search_url, &format!("[{open_122}]"))
            .with(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122",
                pr_122,
            );
        let scan = InstanceScan {
            instances: vec![Instance {
                alias: "gitea".to_string(),
                url: "https://src.opensuse.org".to_string(),
                obs_credentials: None,
                gitea_credentials: Some(geectl::auth::Credentials::Bearer {
                    token: "test-token".to_string(),
                }),
                obs_error: None,
                gitea_error: None,
            }],
            unscannable: Vec::new(),
        };
        let view = run_status_on(Arc::new(http), None, 40, &scan).unwrap();
        assert!(view.contains("1 row(s)"), "view was: {view}");
        // The title's newline is stripped, not rendered: the row
        // is one line carrying both halves.
        let row_lines: Vec<&str> = view
            .lines()
            .filter(|line| line.contains("line1") || line.contains("line2"))
            .collect();
        assert_eq!(row_lines.len(), 1, "view was: {view}");
        assert!(row_lines[0].contains("line1line2"), "view was: {view}");
        assert!(
            row_lines[0].contains("scarabeusivforged"),
            "view was: {view}"
        );
    }

    #[test]
    fn run_status_skipped_search_items_warn_in_the_view() {
        // A search item the read-back could not fetch (404) is
        // skipped, not shown: without a view warning the piped
        // view reads as complete with silently fewer rows.
        let search_url = "https://src.opensuse.org/api/v1/repos/issues/search?type=pulls&state=all&page=1&limit=50";
        let open_122 = r#"{"number": 122, "user": {"login": "scarabeusiv"}, "title": "change_review_state", "body": "A test PR body.", "labels": [], "state": "open", "pull_request": {"merged": false, "draft": false}, "repository": {"full_name": "openSUSE/geectl"}}"#;
        let http = FakeHttpClient::new()
            .with(search_url, &format!("[{open_122}]"))
            .with_status(
                "https://src.opensuse.org/api/v1/repos/openSUSE/geectl/pulls/122",
                404,
                "not found",
            );
        let scan = InstanceScan {
            instances: vec![Instance {
                alias: "gitea".to_string(),
                url: "https://src.opensuse.org".to_string(),
                obs_credentials: None,
                gitea_credentials: Some(geectl::auth::Credentials::Bearer {
                    token: "test-token".to_string(),
                }),
                obs_error: None,
                gitea_error: None,
            }],
            unscannable: Vec::new(),
        };
        let view = run_status_on(Arc::new(http), None, 40, &scan).unwrap();
        assert!(view.contains("0 row(s)"), "view was: {view}");
        assert!(
            view.contains("warning: gitea gitea skipped search items: 1"),
            "view was: {view}"
        );
    }

    #[test]
    fn run_status_multiline_warning_renders_single_line() {
        // A multi-line arm error must not inject extra
        // warning-styled lines into the view.
        let search_url = "https://api.opensuse.org/search/request?match=state%5B%40name%3D%27new%27%20or%20%40name%3D%27review%27%20or%20%40name%3D%27declined%27%5D";
        let http =
            FakeHttpClient::new().with(search_url, "<collection matches=\"0\"></collection>");
        let view = run_status_on(
            Arc::new(http),
            None,
            40,
            &obs_only_scan(
                None,
                Some("gitea credentials half-configured\ninjected line"),
            ),
        )
        .unwrap();
        assert!(view.contains("0 row(s)"), "view was: {view}");
        assert!(
            view.contains(
                "warning: default gitea arm unavailable: gitea credentials half-configuredinjected line"
            ),
            "view was: {view}"
        );
        assert_eq!(
            view.lines()
                .filter(|line| line.starts_with("warning:"))
                .count(),
            1,
            "view was: {view}"
        );
    }

    #[test]
    fn run_status_search_deadline_reached_warns_in_the_view() {
        // A stalled search leg must fail the leg, not the view: the
        // Gitea search never answers inside the deadline, so the
        // view warns `search deadline reached` and renders the
        // (empty) leg instead of stalling. The deadline is 1 s
        // against a 60 s stall, so the test proves the wait ends at
        // the deadline — an implementation without one would sit in
        // the stall for the full 60 s and render rows instead.
        let search_url = "https://src.opensuse.org/api/v1/repos/issues/search?type=pulls&state=all&page=1&limit=50";
        let http = FakeHttpClient::new().with_stalled(search_url);
        let scan = InstanceScan {
            instances: vec![Instance {
                alias: "gitea".to_string(),
                url: "https://src.opensuse.org".to_string(),
                obs_credentials: None,
                gitea_credentials: Some(geectl::auth::Credentials::Bearer {
                    token: "token".to_string(),
                }),
                obs_error: None,
                gitea_error: None,
            }],
            unscannable: Vec::new(),
        };
        let view = run_status_on_with_search_deadline(Arc::new(http), None, 40, &scan, 1).unwrap();
        assert!(view.contains("0 row(s)"), "view was: {view}");
        assert!(
            view.contains("warning: gitea gitea search failed:"),
            "view was: {view}"
        );
        assert!(view.contains("search deadline reached"), "view was: {view}");
    }

    #[test]
    fn search_deadline_is_the_detail_deadline() {
        // The constant is the detail deadline, not a second copy
        // of its value: a drifted literal would silently re-split
        // the two deadlines the doc claims are the same.
        assert_eq!(STATUS_SEARCH_DEADLINE_SECS, STATUS_DETAIL_DEADLINE_SECS);
    }
}
