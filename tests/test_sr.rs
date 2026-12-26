//! Integration tests for SR filing through geectl: the dry-run exercise
//! (logs the exact payload, files nothing) and the live path (POSTs the
//! XML, returns the request id), plus the credential requirement.
//!
//! The filing itself is geectl's (`geectl::obs::SrFiling`); these tests
//! pin freshcrab's side of the seam — the fake HTTP client behind
//! geectl's client, and the payload shape freshcrab files — not
//! geectl's parsers or XML rendering, which geectl tests itself.
//! The create URL carries the submit pin (`addrevision=1`): the
//! canned POST must match the URL geectl posts to, or the fake
//! answers nothing and the live tests fail on a missing response.

// Uses the test doubles: packaging strips the path-only self
// dev-dependency that enables test-support in the workspace,
// so packaged runs need cargo test --features test-support.
#![cfg(feature = "test-support")]

use freshcrab::credential_policy::SshObsClient;
use freshcrab::http::FakeHttpClient;
use geectl::auth::Credentials;
use geectl::error::ErrorKind;
use geectl::obs::{DryRun, SrFiling, SrPayload};

fn payload() -> SrPayload {
    SrPayload::new(
        "home:scarabeus_iv",
        "foo",
        "devel:languages:python",
        "foo",
        "Update foo to 2.0",
        "- Update to version 2.0.\n",
        &[],
    )
    .unwrap()
}

/// The OBS search URL for open submit requests on the filed hop,
/// from a throwaway geectl client. Geectl 0.3.0 scopes the supersede
/// lookup to the hop (source + target project/package), so the
/// package-scoped search URL is no longer queried at filing time.
fn hop_search_url() -> String {
    let probe = FakeHttpClient::new();
    let obs = freshcrab::test_support::test_obs_client(&probe);
    obs.search_url_for_target("home:scarabeus_iv", "foo", "devel:languages:python", "foo")
        .unwrap()
}

/// The post-create sweep URL for this hop: the search for the hop's
/// open submits after filing, encoded with geectl's query encoder.
fn sweep_url() -> String {
    let sweep_match = "(state/@name='new' or state/@name='review') and action/@type='submit' and action[source/@project='home:scarabeus_iv' and source/@package='foo' and target/@project='devel:languages:python' and target/@package='foo']";
    format!(
        "https://api.opensuse.org/search/request?match={}",
        geectl::url::encode_query_value(sweep_match)
    )
}

/// Geectl 0.3.2 verifies the filing target against the Factory
/// record before filing: it reads the target package meta in
/// Factory and requires the recorded devel to match the target.
/// The canned meta records this test target as the devel. The
/// scmsync guard reads the target project meta too: no scmsync
/// element, so the target is not scmsync-fed.
fn with_factory_meta(http: FakeHttpClient) -> FakeHttpClient {
    http.with(
        "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
        "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:languages:python\" package=\"foo\"/></package>",
    )
    .with(
        "https://api.opensuse.org/source/devel:languages:python/_meta",
        "<project name=\"devel:languages:python\"><title>python</title></project>",
    )
}

/// The two `foo.spec` bodies at the given versions, one copy, so
/// a future edit cannot silently diverge the two. The live version
/// guard and the validator registry both read them.
fn with_spec_bodies_versions(
    http: FakeHttpClient,
    source_version: &str,
    target_version: &str,
) -> FakeHttpClient {
    let source_spec = format!("Name: foo\nVersion: {source_version}\nRelease: 1\n\n%changelog\n");
    let target_spec = format!("Name: foo\nVersion: {target_version}\nRelease: 1\n\n%changelog\n");
    http.with(
        "https://api.opensuse.org/source/home:scarabeus_iv/foo/foo.spec",
        &source_spec,
    )
    .with(
        "https://api.opensuse.org/source/devel:languages:python/foo/foo.spec",
        &target_spec,
    )
}

/// Geectl 0.3.8 runs the source-vs-base validator registry on every
/// filing, so the filing reads the source and target listings and
/// their `.spec`/`.changes` files first. The canned views are a
/// clean upgrade: source 2.0 over target 1.0, no Source:/Patch:
/// entries, no copyright holders, and a changelog entry whose
/// detail is nested under the update line.
fn with_validator_views(http: FakeHttpClient) -> FakeHttpClient {
    with_validator_views_versions(http, "2.0", "1.0")
}

/// The same views at the given spec versions: the clean upgrade
/// is source 2.0 over target 1.0; the downgrade variant files
/// source 1.0 over target 2.0, which the version-downgrade guard
/// refuses. The listings are the same in both; the source
/// `.changes` top entry tracks the source spec version, so the
/// source side of the downgrade variant reads 1.0 throughout.
fn with_validator_views_versions(
    http: FakeHttpClient,
    source_version: &str,
    target_version: &str,
) -> FakeHttpClient {
    let listing = |spec_md5: &str, changes_md5: &str| {
        format!(
            "<directory name=\"foo\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"><entry name=\"foo.spec\" md5=\"{spec_md5}\" size=\"40\"/><entry name=\"foo.changes\" md5=\"{changes_md5}\" size=\"400\"/></directory>"
        )
    };
    let source_changes = format!(
        "-------------------------------------------------------------------\nSun Dec  6 12:00:00 UTC 2026 - Tomas Chvatal <tomas.chvatal@gmail.com>\n\n- Update to version {source_version}.\n  * No user-visible changes.\n\n-------------------------------------------------------------------\nTue Dec  1 12:00:00 UTC 2026 - Tomas Chvatal <tomas.chvatal@gmail.com>\n\n- Update to 1.0.\n"
    );
    let target_changes = "-------------------------------------------------------------------\nTue Dec  1 12:00:00 UTC 2026 - Tomas Chvatal <tomas.chvatal@gmail.com>\n\n- Update to 1.0.\n";
    with_spec_bodies_versions(http, source_version, target_version)
        .with(
            "https://api.opensuse.org/source/home:scarabeus_iv/foo",
            &listing(
                "11111111111111111111111111111111",
                "22222222222222222222222222222222",
            ),
        )
        .with(
            "https://api.opensuse.org/source/home:scarabeus_iv/foo/foo.changes",
            &source_changes,
        )
        .with(
            "https://api.opensuse.org/source/devel:languages:python/foo",
            &listing(
                "33333333333333333333333333333333",
                "44444444444444444444444444444444",
            ),
        )
        .with(
            "https://api.opensuse.org/source/devel:languages:python/foo/foo.changes",
            target_changes,
        )
}

fn obs_with_creds(http: &FakeHttpClient) -> geectl::obs::ObsClient<'_> {
    freshcrab::test_support::test_raw_obs_client_as(http, "scarabeus_iv")
}

#[test]
fn dry_run_logs_payload_and_posts_nothing() {
    let dry = DryRun::new(true);
    let http = with_validator_views(with_factory_meta(FakeHttpClient::new())).with_post(
        "https://api.opensuse.org/request?cmd=create&addrevision=1",
        "<request id=\"1400001\"></request>",
    );
    let obs = obs_with_creds(&http);
    let filing = SrFiling::new(&obs, &dry, geectl::validators::ValidatorRegistry::new());
    let result = filing.file(&payload()).unwrap();
    assert_eq!(result, None);
    // The POST count is zero.
    assert!(http.posted().is_empty());
    // The dry-run plan records the would-file action. The filing runs
    // through geectl's DryRun, so the lines land in geectl's plan, not
    // freshcrab's.
    assert!(
        dry.plan()
            .iter()
            .any(|l| l.contains("would: file submit request for foo to devel:languages:python"))
    );
    // And the would-be payload detail lines are there too.
    assert!(
        dry.plan()
            .iter()
            .any(|l| l.contains("source: home:scarabeus_iv/foo"))
    );
}

#[test]
fn live_posts_xml_and_returns_request_id() {
    let live = DryRun::new(false);
    let http = with_validator_views(with_factory_meta(FakeHttpClient::new()))
        .with(&hop_search_url(), "<collection matches=\"0\"></collection>")
        .with(&sweep_url(), "<collection matches=\"0\"></collection>")
        .with_post(
            "https://api.opensuse.org/request?cmd=create&addrevision=1",
            "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>",
        );
    let obs = obs_with_creds(&http);
    let filing = SrFiling::new(&obs, &live, geectl::validators::ValidatorRegistry::new());
    let result = filing.file(&payload()).unwrap();
    assert_eq!(result.map(|filed| filed.id), Some("1400001".to_string()));
    let posted = http.posted();
    assert_eq!(http.posted_auth(), vec![true]);
    assert_eq!(posted.len(), 1);
    assert_eq!(
        posted[0].0,
        "https://api.opensuse.org/request?cmd=create&addrevision=1"
    );
    assert!(posted[0].1.contains("<action type=\"submit\">"));
    assert!(
        posted[0]
            .1
            .contains("<source project=\"home:scarabeus_iv\" package=\"foo\" />")
    );
    assert!(
        posted[0]
            .1
            .contains("<target project=\"devel:languages:python\" package=\"foo\" />")
    );
    assert!(posted[0].1.contains("Update foo to 2.0"));
    // The filed SR carries the cleanup default: the source branch dies
    // on accept.
    assert!(
        posted[0]
            .1
            .contains("<options><sourceupdate>cleanup</sourceupdate></options>")
    );
    // The post-create sweep is a credentialed search: it lands in
    // the authed GETs, not the plain ones.
    assert!(http.authed_gets().contains(&sweep_url()));
}

#[test]
fn live_without_credentials_fails_closed() {
    let http = FakeHttpClient::new().with_post(
        "https://api.opensuse.org/request?cmd=create&addrevision=1",
        "<request id=\"1400001\"></request>",
    );
    // No credentials: geectl 0.4.0 refuses to build the client at
    // all, so the filing never starts and no POST is attempted.
    let Err(err) = SshObsClient::with_credentials(&http, Credentials::None) else {
        panic!("client built without credentials");
    };
    assert_eq!(err.kind(), ErrorKind::MissingCredentials);
    assert!(http.posted().is_empty());
}

#[test]
fn create_request_rejects_unexpected_response() {
    let live = DryRun::new(false);
    let http = with_validator_views(with_factory_meta(FakeHttpClient::new()))
        .with(&hop_search_url(), "<collection matches=\"0\"></collection>")
        .with_post(
            "https://api.opensuse.org/request?cmd=create&addrevision=1",
            "<not-a-request></not-a-request>",
        );
    let obs = obs_with_creds(&http);
    let filing = SrFiling::new(&obs, &live, geectl::validators::ValidatorRegistry::new());
    assert!(filing.file(&payload()).is_err());
}

/// The downgrade variant: source 1.0 over target 2.0, which the
/// version-downgrade guard refuses as an error finding.
fn with_downgrade_validator_views(http: FakeHttpClient) -> FakeHttpClient {
    with_validator_views_versions(http, "1.0", "2.0")
}

#[test]
fn error_finding_refuses_filing() {
    // An error-severity finding refuses the filing
    // inside geectl — the version-downgrade guard fires on a
    // source spec older than the target, and the refusal arrives
    // as InvalidInput naming the rule. No POST is attempted.
    let live = DryRun::new(false);
    let http = with_downgrade_validator_views(with_factory_meta(FakeHttpClient::new()))
        .with(&hop_search_url(), "<collection matches=\"0\"></collection>")
        .with(&sweep_url(), "<collection matches=\"0\"></collection>")
        .with_post(
            "https://api.opensuse.org/request?cmd=create&addrevision=1",
            "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>",
        );
    let obs = obs_with_creds(&http);
    let filing = SrFiling::new(&obs, &live, geectl::validators::ValidatorRegistry::new());
    let err = filing.file(&payload()).expect_err("downgrade must refuse");
    assert_eq!(err.kind(), ErrorKind::InvalidInput);
    assert!(
        err.to_string().contains("version-downgrade"),
        "refusal names the rule: {err}"
    );
    assert!(http.posted().is_empty());
}
