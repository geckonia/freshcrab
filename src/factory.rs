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

/// Extract the Version field from a spec file. Returns None if absent.
/// The field is read through `crate::version::spec_version_line` —
/// the one `Version:` reader, shared with the review-queue bump
/// classifier — so a trailing comment is never part of the version.
/// A `Version:` tag that names the `version` macro resolves against
/// the spec's own `%define` / `%global version`: the tag names the
/// macro, the define carries the value. An unresolvable reference
/// yields None (the version is unavailable), never the literal
/// `%{version}` — a literal macro reference compares as garbage
/// through rpmvercmp.
pub fn parse_spec_version(spec_text: &str) -> Option<String> {
    // The define may sit anywhere in the file, so it is collected
    // before the `Version:` tag is read.
    let macro_version = spec_text
        .lines()
        .find_map(crate::version::spec_version_macro_value);
    for line in spec_text.lines() {
        let Some(version) = crate::version::spec_version_line(line) else {
            continue;
        };
        if crate::version::is_version_macro_reference(&version) {
            // A value that is itself a macro reference is still not
            // a version.
            return macro_version.filter(|v| !v.starts_with('%'));
        }
        return Some(version);
    }
    None
}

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
