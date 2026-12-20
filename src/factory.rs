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
        // macro defined through another macro expands through it.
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
    fn version_defines_stop_at_the_first_section() {
        // A define in a section body is not a preamble definition:
        // it must not override the version component, and a
        // version built only from a section-local define is no
        // version at all.
        for section in [
            "%description",
            "%prep",
            "%build",
            "%install",
            "%check",
            "%files",
            "%changelog",
            "%package sub",
        ] {
            let spec = format!(
                "%define major 1\nName: foo\nVersion: %{{major}}.0\n{section}\n%define major 9\n"
            );
            assert_eq!(
                parse_spec_version(&spec),
                Some("1.0".to_string()),
                "{section}"
            );
            let spec = format!("Name: foo\nVersion: %{{major}}.0\n{section}\n%define major 9\n");
            assert_eq!(parse_spec_version(&spec), None, "{section}");
        }
        // A `Version:` tag inside a subpackage section is the
        // subpackage's, never the main package's.
        let spec = "Name: foo\n%description\ntext\n%package sub\nVersion: 9.9\n";
        assert_eq!(parse_spec_version(spec), None);
    }

    #[test]
    fn version_conditional_defines_are_unresolvable() {
        // The condition is not evaluated, so a define guarded by
        // `%if` cannot be trusted: both branches, and a lone
        // guarded define, read as no version instead of whichever
        // branch happens to come last.
        let spec = "%if 0%{?fedora}\n%define major 2\n%else\n%define major 1\n%endif\nVersion: %{major}.0\n";
        assert_eq!(parse_spec_version(spec), None);
        let spec = "%ifarch x86_64\n%define major 2\n%endif\nVersion: %{major}.0\n";
        assert_eq!(parse_spec_version(spec), None);
        let spec = "%if 0%{?fedora}\n%define dist .fc\n%endif\nVersion: 1.0%{?dist}\n";
        assert_eq!(parse_spec_version(spec), None);
        // A guarded redefinition with the same value changes
        // nothing, and an unguarded definition after the guard
        // overwrites either branch.
        let spec =
            "%define major 1\n%if 0%{?fedora}\n%define major 1\n%endif\nVersion: %{major}.0\n";
        assert_eq!(parse_spec_version(spec), Some("1.0".to_string()));
        let spec = "%if 0%{?fedora}\n%define major 2\n%else\n%define major 9\n%endif\n%define major 1\nVersion: %{major}.0\n";
        assert_eq!(parse_spec_version(spec), Some("1.0".to_string()));
        // A guarded `Version:` tag is likewise unresolvable,
        // whether or not an unguarded tag also appears.
        let spec = "%if 0%{?fedora}\nVersion: 2.0\n%else\nVersion: 1.0\n%endif\n";
        assert_eq!(parse_spec_version(spec), None);
        let spec = "Version: 1.0\n%if 0%{?fedora}\nVersion: 2.0\n%endif\n";
        assert_eq!(parse_spec_version(spec), None);
    }

    #[test]
    fn version_empty_and_undefine_clear_a_define() {
        // An empty redefinition clears the earlier value instead
        // of leaving it in force, and `%undefine` removes it.
        let spec = "%define dist .fc\n%define dist\nVersion: 1.0%{?dist}\n";
        assert_eq!(parse_spec_version(spec), Some("1.0".to_string()));
        let spec = "%define major 1\n%undefine major\nVersion: %{major}.0\n";
        assert_eq!(parse_spec_version(spec), None);
        let spec = "%define dist .fc\n%undefine dist\nVersion: 1.0%{?dist}\n";
        assert_eq!(parse_spec_version(spec), Some("1.0".to_string()));
    }

    #[test]
    fn version_conditional_value_form_expands() {
        // `%{?name:value}` expands the value when the macro is
        // defined and nothing when it is not; `%{!?name:value}`
        // is the inverse. A colon form without the `?` is not a
        // macro this reader expands, so it stays unresolvable.
        assert_eq!(
            parse_spec_version("%define dist 1\nVersion: 1.0%{?dist:.fc}\n"),
            Some("1.0.fc".to_string())
        );
        assert_eq!(
            parse_spec_version("Version: 1.0%{?dist:.fc}\n"),
            Some("1.0".to_string())
        );
        assert_eq!(
            parse_spec_version("%define dist 1\nVersion: 1.0%{!?dist:.fc}\n"),
            Some("1.0".to_string())
        );
        assert_eq!(
            parse_spec_version("Version: 1.0%{!?dist:.fc}\n"),
            Some("1.0.fc".to_string())
        );
        assert_eq!(
            parse_spec_version("%define dist 1\nVersion: 1.0%{dist:.fc}\n"),
            None
        );
    }

    #[test]
    fn version_global_expands_at_definition_define_lazily() {
        // RPM timing: `%global` expands its body when defined,
        // `%define` when used. A later redefinition therefore
        // changes a define-built version but not a global-built
        // one, and undefinition after a global cannot take the
        // snapshot back.
        let spec = "%define a 1\n%global b %{a}\n%define a 2\nVersion: %{b}.0\n";
        assert_eq!(parse_spec_version(spec), Some("1.0".to_string()));
        let spec = "%define a 1\n%define b %{a}\n%define a 2\nVersion: %{b}.0\n";
        assert_eq!(parse_spec_version(spec), Some("2.0".to_string()));
        let spec = "%define a 1\n%global b %{a}\n%undefine a\nVersion: %{b}.0\n";
        assert_eq!(parse_spec_version(spec), Some("1.0".to_string()));
        // A global naming a not-yet-defined macro keeps it
        // literal in the snapshot, so a later definition still
        // expands at use; an escaped macro in a global likewise
        // expands at use (the escape is consumed by the
        // definition-time expansion), while in a define it
        // stays literal.
        let spec = "%global b %{a}\n%define a 2\nVersion: %{b}.0\n";
        assert_eq!(parse_spec_version(spec), Some("2.0".to_string()));
        let spec = "%define b 2\n%global a %%{b}\n%define b 3\nVersion: %{a}.0\n";
        assert_eq!(parse_spec_version(spec), Some("3.0".to_string()));
        let spec = "%define b 2\n%define a %%{b}\nVersion: %{a}.0\n";
        assert_eq!(parse_spec_version(spec), None);
        // A global can build on the value it replaces.
        let spec = "%define a 1\n%global a %{a}2\nVersion: %{a}.0\n";
        assert_eq!(parse_spec_version(spec), Some("12.0".to_string()));
    }

    #[test]
    fn version_adjacent_percent_expansions() {
        // Adjacent macros expand independently, braced or bare.
        let spec = "%define a 1\n%define b 2\nVersion: %{a}%{b}\n";
        assert_eq!(parse_spec_version(spec), Some("12".to_string()));
        let spec = "%define a 1\n%define b 2\nVersion: %a%b\n";
        assert_eq!(parse_spec_version(spec), Some("12".to_string()));
        // A `%` produced by an expansion does not form a macro
        // with the text after it: RPM reads `%{a}{b}` with
        // `a` = `%` as the literal `%{b}`, never as `b`'s value.
        let spec = "%define a %\n%define b 2\nVersion: %{a}{b}\n";
        assert_eq!(parse_spec_version(spec), None);
        let spec = "%define a %\n%define b 2\nVersion: %{a}b\n";
        assert_eq!(parse_spec_version(spec), None);
        // An escaped percent next to a macro stays literal.
        let spec = "%define a 1\nVersion: %%%{a}\n";
        assert_eq!(parse_spec_version(spec), None);
    }

    #[test]
    fn version_conditional_syntax_forms() {
        // The bare negated form expands to nothing either way,
        // an empty conditional value is the bare form, and a
        // conditional value may itself carry a macro.
        assert_eq!(
            parse_spec_version("%define dist .fc\nVersion: 1.0%{!?dist}\n"),
            Some("1.0".to_string())
        );
        assert_eq!(
            parse_spec_version("Version: 1.0%{!?dist}\n"),
            Some("1.0".to_string())
        );
        assert_eq!(
            parse_spec_version("%define dist .fc\nVersion: 1.0%{?dist:}\n"),
            Some("1.0.fc".to_string())
        );
        assert_eq!(
            parse_spec_version("Version: 1.0%{?dist:}\n"),
            Some("1.0".to_string())
        );
        assert_eq!(
            parse_spec_version("%define dist 1\n%define sfx .fc\nVersion: 1.0%{?dist:%{sfx}}\n"),
            Some("1.0.fc".to_string())
        );
        assert_eq!(
            parse_spec_version("%define sfx .fc\nVersion: 1.0%{?dist:%{sfx}}\n"),
            Some("1.0".to_string())
        );
        assert_eq!(
            parse_spec_version("%define sfx .fc\nVersion: 1.0%{!?dist:%{sfx}}\n"),
            Some("1.0.fc".to_string())
        );
        // The defined/with builtins answer 1/0.
        assert_eq!(
            parse_spec_version("%define dist 1\nVersion: 1.0%{defined dist}\n"),
            Some("1.01".to_string())
        );
        assert_eq!(
            parse_spec_version("Version: 1.0%{undefined dist}\n"),
            Some("1.01".to_string())
        );
        assert_eq!(
            parse_spec_version("%define with_dist 1\nVersion: 1.0%{with dist}\n"),
            Some("1.01".to_string())
        );
        assert_eq!(
            parse_spec_version("%define without_dist 1\nVersion: 1.0%{without dist}\n"),
            Some("1.01".to_string())
        );
        // `%bcond_without` defines `with_<name>`,
        // `%bcond_with` defines nothing, and
        // `%{nil}` is the empty macro, defined for the
        // conditional forms.
        assert_eq!(
            parse_spec_version("%bcond_with dist\nVersion: 1.0%{with dist}\n"),
            Some("1.00".to_string())
        );
        assert_eq!(
            parse_spec_version("%bcond_without dist\nVersion: 1.0%{with dist}\n"),
            Some("1.01".to_string())
        );
        assert_eq!(
            parse_spec_version("Version: 1.0%{?nil:.fc}%{nil}\n"),
            Some("1.0.fc".to_string())
        );
        // A global naming a guarded macro snapshots a value
        // the reader cannot know: unresolvable, not the
        // branch that happens to come last.
        let spec = "%if 0%{?fedora}\n%define a 1\n%else\n%define a 2\n%endif\n%global b %{a}\nVersion: %{b}.0\n";
        assert_eq!(parse_spec_version(spec), None);
    }

    #[test]
    fn version_global_snapshot_does_not_launder_unresolvable() {
        // A snapshot that captured a value this reader cannot
        // know — guarded, rpm-evaluated, or a builtin over a
        // guarded macro, even through another define — stays
        // unresolvable; a later redefinition cannot launder
        // the literal leftover into a plausible version.
        let spec = "%if 0%{?fedora}\n%define a 1\n%else\n%define a 2\n%endif\n%define c %{a}\n%global b %{c}\n%define a 3\nVersion: %{b}.0\n";
        assert_eq!(parse_spec_version(spec), None);
        let spec = "%define c %{lua:print(7)}\n%global b %{c}\n%define c 2\nVersion: %{b}.0\n";
        assert_eq!(parse_spec_version(spec), None);
        let spec = "%if 0%{?fedora}\n%define a 1\n%endif\n%global b %{defined a}\n%undefine a\nVersion: 1.0%{b}\n";
        assert_eq!(parse_spec_version(spec), None);
    }

    #[test]
    fn version_bcond_and_without_follow_rpm() {
        // `%{without foo}` is "not defined with_foo";
        // `%bcond_with` defines nothing, `%bcond_without`
        // defines `with_foo`.
        assert_eq!(
            parse_spec_version("Version: 1.0%{without dist}\n"),
            Some("1.01".to_string())
        );
        assert_eq!(
            parse_spec_version(
                "%bcond_with dist\nVersion: 1.0%{defined without_dist}%{without dist}\n"
            ),
            Some("1.001".to_string())
        );
        assert_eq!(
            parse_spec_version(
                "%define with_dist 1\n%define without_dist 1\nVersion: 1.0%{without dist}\n"
            ),
            Some("1.00".to_string())
        );
        assert_eq!(
            parse_spec_version("Version: 1.0%{defined nil}%{undefined nil}\n"),
            Some("1.010".to_string())
        );
        // A `#` smuggled through a conditional value is not a
        // version.
        assert_eq!(
            parse_spec_version("%define dist 1\nVersion: 1.0%{?dist:.fc#x}\n"),
            None
        );
    }

    #[test]
    fn version_guarded_restate_with_references_stays_unresolvable() {
        // A guarded definition restating a lazy define whose
        // body references another macro is not a restatement:
        // the referenced value can still change.
        let spec = "%if 0%{?fedora}\n%define c 1\n%else\n%define c 2\n%endif\n%define b %{c}\n%global b %{c}\n%define c 3\nVersion: %{b}.0\n";
        assert_eq!(parse_spec_version(spec), None);
        // Epoch and the other preamble tags define their
        // macros; `_with_` definitions feed `%{with}`.
        assert_eq!(
            parse_spec_version("Epoch: 2\nVersion: 1.0%{defined epoch}\n"),
            Some("1.01".to_string())
        );
        assert_eq!(
            parse_spec_version(
                "%define _with_dist 1\n%bcond_with dist\nVersion: 1.0%{with dist}\n"
            ),
            Some("1.01".to_string())
        );
        // `%undefine nil` removes the empty macro: the
        // conditional forms no longer read it as defined.
        assert_eq!(
            parse_spec_version("%undefine nil\nVersion: 1.0%{defined nil}\n"),
            None
        );
        // Characters RPM rejects in a version do not read as
        // one through a conditional value.
        assert_eq!(
            parse_spec_version("%define dist 1\nVersion: 1.0%{?dist:-1}\n"),
            None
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
