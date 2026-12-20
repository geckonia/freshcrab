//! Factory client: the current version of a package on openSUSE Factory.
//!
//! The Factory reads go through the credentialed client:
//! `ObsClient::cat` for the spec and `ObsClient::list_packages` for
//! the package list, both over `/source/...` with the client's
//! credentials. freshcrab implements
//! no OBS logic of its own here: endpoint construction, URL building,
//! and directory XML parsing all live in geectl (see
//! docs/architecture.md for the rule). The spec Version field is parsed
//! locally: it is a package-file field, not OBS wire XML.

use geectl::error::GeectlError;
use geectl::obs::ObsClient;

/// The Factory project. The geectl OBS client carries its own copy of
/// the API base.
pub const FACTORY_PROJECT: &str = "openSUSE:Factory";

/// Extract the Version field from a spec file, macro-expanded:
/// the shared reader in `crate::version`, so the Factory path,
/// the review-queue bump classifier, and the Source0 macro
/// expansion all read one spec grammar.
pub use crate::version::parse_spec_version;

#[derive(Clone, Copy)]
pub struct FactoryClient<'a> {
    obs: &'a ObsClient<'a>,
}

impl<'a> FactoryClient<'a> {
    pub fn new(obs: &'a ObsClient<'a>) -> Self {
        FactoryClient { obs }
    }

    /// Return the raw spec text for `package` on Factory.
    pub fn get_spec(&self, package: &str) -> Result<String, GeectlError> {
        let file = format!("{package}.spec");
        crate::error::guarded_geectl(|| self.obs.cat(FACTORY_PROJECT, package, &file, None))
    }

    /// Return the raw `_service` file for `package` on Factory.
    /// The watcher reads it only as the `_service` obs_scm fallback,
    /// when the spec's `URL:` / `Source0:` resolve to no upstream.
    pub fn get_service(&self, package: &str) -> Result<String, GeectlError> {
        crate::error::guarded_geectl(|| self.obs.cat(FACTORY_PROJECT, package, "_service", None))
    }

    /// Return the Factory Version of `package`, or None.
    pub fn get_version(&self, package: &str) -> Result<Option<String>, GeectlError> {
        Ok(parse_spec_version(&self.get_spec(package)?))
    }

    /// Return the list of package names on Factory.
    pub fn list_packages(&self) -> Result<Vec<String>, GeectlError> {
        crate::error::guarded_geectl(|| self.obs.list_packages(FACTORY_PROJECT))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::FakeHttpClient;

    const SPEC_URL: &str = "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.spec";
    const LIST_URL: &str = "https://api.opensuse.org/source/openSUSE:Factory";

    #[test]
    fn version_found() {
        let spec = "Name: foo\nVersion: 1.2.3\nRelease: 1\n";
        assert_eq!(parse_spec_version(spec), Some("1.2.3".to_string()));
    }

    #[test]
    fn version_missing() {
        let spec = "Name: foo\nRelease: 1\n";
        assert_eq!(parse_spec_version(spec), None);
    }

    #[test]
    fn version_with_tilde() {
        let spec = "Version: 2.0~rc1\n";
        assert_eq!(parse_spec_version(spec), Some("2.0~rc1".to_string()));
    }

    #[test]
    fn version_ignores_trailing_comment() {
        let spec = "Name: foo\nVersion: 1.1 # comment\nRelease: 1\n";
        assert_eq!(parse_spec_version(spec), Some("1.1".to_string()));
    }

    #[test]
    fn version_with_leading_space() {
        let spec = "Name: foo\n  Version: 1.1\nRelease: 1\n";
        assert_eq!(parse_spec_version(spec), Some("1.1".to_string()));
    }

    #[test]
    fn version_macro_resolves_from_define() {
        let spec = "%define version 1.2\nName: foo\nVersion: %{version}\nRelease: 1\n";
        assert_eq!(parse_spec_version(spec), Some("1.2".to_string()));
    }

    #[test]
    fn version_macro_resolves_from_global() {
        let spec = "%global version 1.4\nName: foo\nVersion: %{version}\n";
        assert_eq!(parse_spec_version(spec), Some("1.4".to_string()));
    }

    #[test]
    fn version_macro_unresolvable_is_none() {
        let spec = "Name: foo\nVersion: %{version}\nRelease: 1\n";
        assert_eq!(parse_spec_version(spec), None);
    }

    #[test]
    fn version_macro_value_that_is_a_macro_is_none() {
        let spec = "%define version %{major}.0\nName: foo\nVersion: %{version}\n";
        assert_eq!(parse_spec_version(spec), None);
    }

    #[test]
    fn version_macro_defined_after_tag() {
        let spec = "Name: foo\nVersion: %{version}\n%define version 1.3\n";
        assert_eq!(parse_spec_version(spec), Some("1.3".to_string()));
    }

    #[test]
    fn version_macro_composite_expands() {
        let spec = "%define major 1\n%global minor 2\nName: foo\nVersion: %{major}.%{minor}\n";
        assert_eq!(parse_spec_version(spec), Some("1.2".to_string()));
        let spec = "%define major 1\n%define minor 2\nVersion: %major.%minor\n";
        assert_eq!(parse_spec_version(spec), Some("1.2".to_string()));
        // A define after the tag still resolves, and a version
        // macro defined through another macro expands in passes.
        let spec = "Version: %{version}\n%define version %{major}.0\n%define major 3\n";
        assert_eq!(parse_spec_version(spec), Some("3.0".to_string()));
    }

    #[test]
    fn version_last_define_wins() {
        let spec = "%define major 1\n%define major 2\nVersion: %{major}.0\n";
        assert_eq!(parse_spec_version(spec), Some("2.0".to_string()));
        let spec = "%define version 1.0\n%global version 2.0\nVersion: %{version}\n";
        assert_eq!(parse_spec_version(spec), Some("2.0".to_string()));
    }

    #[test]
    fn version_tag_casefolds() {
        assert_eq!(
            parse_spec_version("VERSION: 1.2\n"),
            Some("1.2".to_string())
        );
        assert_eq!(
            parse_spec_version("version: 1.2\n"),
            Some("1.2".to_string())
        );
    }

    #[test]
    fn version_leftover_macro_is_none() {
        // An undefined macro in the value is not a version: the
        // literal must never reach rpmvercmp.
        assert_eq!(parse_spec_version("Version: 1.0%{dist}\n"), None);
        assert_eq!(
            parse_spec_version("%define major 1\nVersion: %{major}.%{minor}\n"),
            None
        );
        assert_eq!(parse_spec_version("Version: 1.0%\n"), None);
        // A conditional macro expands to empty when undefined and
        // to its value when defined.
        assert_eq!(
            parse_spec_version("Version: 1.0%{?dist}\n"),
            Some("1.0".to_string())
        );
        assert_eq!(
            parse_spec_version("%define dist .fc\nVersion: 1.0%{?dist}\n"),
            Some("1.0.fc".to_string())
        );
    }

    #[test]
    fn get_spec_reads_through_geectl_cat() {
        let http = FakeHttpClient::new().with(SPEC_URL, "Name: foo\nVersion: 1.2.3\nRelease: 1\n");
        let obs = crate::test_support::test_obs_client(&http);
        let factory = FactoryClient::new(&obs);
        assert_eq!(
            factory.get_spec("foo").unwrap(),
            "Name: foo\nVersion: 1.2.3\nRelease: 1\n"
        );
        assert_eq!(
            factory.get_version("foo").unwrap(),
            Some("1.2.3".to_string())
        );
    }

    #[test]
    fn get_service_reads_through_geectl_cat() {
        let http = FakeHttpClient::new().with(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/_service",
            "<services><service name=\"obs_scm\"><param name=\"url\">https://github.com/owner/foo.git</param></service></services>",
        );
        let obs = crate::test_support::test_obs_client(&http);
        let factory = FactoryClient::new(&obs);
        assert!(
            factory
                .get_service("foo")
                .unwrap()
                .contains("https://github.com/owner/foo.git")
        );
    }

    #[test]
    fn list_packages_reads_through_geectl() {
        let http = FakeHttpClient::new().with(
            LIST_URL,
            "<directory><entry name=\"bar\"/><entry name=\"foo\"/></directory>",
        );
        let obs = crate::test_support::test_obs_client(&http);
        let factory = FactoryClient::new(&obs);
        assert_eq!(
            factory.list_packages().unwrap(),
            vec!["bar".to_string(), "foo".to_string()]
        );
    }

    #[test]
    fn get_spec_encodes_plus_in_package_name() {
        // Geectl percent-encodes `+` in path segments; the server decodes
        // both forms to the same segment, so the canned URL carries the
        // encoded form.
        let url =
            "https://api.opensuse.org/source/openSUSE:Factory/libdbus-c%2B%2B/libdbus-c%2B%2B.spec";
        let http = FakeHttpClient::new().with(url, "Name: libdbus-c++\nVersion: 0.9.0\n");
        let obs = crate::test_support::test_obs_client(&http);
        let factory = FactoryClient::new(&obs);
        assert_eq!(
            factory.get_version("libdbus-c++").unwrap(),
            Some("0.9.0".to_string())
        );
    }

    #[test]
    fn dot_leading_package_is_rejected() {
        let http = FakeHttpClient::new();
        let obs = crate::test_support::test_obs_client(&http);
        let factory = FactoryClient::new(&obs);
        let err = factory.get_spec(".foo").unwrap_err();
        assert_eq!(err.kind(), geectl::error::ErrorKind::InvalidInput);
    }

    #[test]
    fn list_packages_parses_live_shaped_listing() {
        // Shaped like the real Factory listing: entries carry extra
        // attributes (multibuild flavors carry `originpackage`), and
        // the document ends with a trailing newline.
        let http = FakeHttpClient::new().with(
            LIST_URL,
            "<directory>\n<entry name=\"bar\" originpackage=\"bar\"/>\n<entry name=\"foo:flavor\"/>\n</directory>\n",
        );
        let obs = crate::test_support::test_obs_client(&http);
        let factory = FactoryClient::new(&obs);
        assert_eq!(
            factory.list_packages().unwrap(),
            vec!["bar".to_string(), "foo:flavor".to_string()]
        );
    }

    #[test]
    fn list_packages_rejects_malformed_listing() {
        let http = FakeHttpClient::new().with(LIST_URL, "<directory><entry /></directory>");
        let obs = crate::test_support::test_obs_client(&http);
        let factory = FactoryClient::new(&obs);
        assert!(factory.list_packages().is_err());
    }
}
