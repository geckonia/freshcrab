use super::parse_workflow_reviewers;

#[test]
fn workflow_reviewers_array_and_absent() {
    let body = r#"{
        // the reviewers for this repo
        "Reviewers": ["alice", "bob"],
    }"#;
    assert_eq!(
        parse_workflow_reviewers(body).unwrap(),
        vec!["alice".to_string(), "bob".to_string()]
    );
    assert!(parse_workflow_reviewers("{}").unwrap().is_empty());
    assert!(
        parse_workflow_reviewers(r#"{"Reviewers": []}"#)
            .unwrap()
            .is_empty()
    );
}

#[test]
fn workflow_reviewers_dict_keys_and_markers_fail() {
    let body = r#"{"Reviewers": {"alice": {}, "bob": {}}}"#;
    assert_eq!(
        parse_workflow_reviewers(body).unwrap(),
        vec!["alice".to_string(), "bob".to_string()]
    );
    assert!(parse_workflow_reviewers(r#"{"Reviewers": ["+alice"]}"#).is_err());
    assert!(parse_workflow_reviewers(r#"{"Reviewers": "alice"}"#).is_err());
    assert!(parse_workflow_reviewers("not json").is_err());
    assert!(parse_workflow_reviewers("[1, 2]").is_err());
    // A // inside a string survives the strip.
    let body = r#"{"Reviewers": ["a//b"]}"#;
    assert!(parse_workflow_reviewers(body).is_err());
}
#[test]
fn duplicated_binaries_adapter_reads_through_the_gateway() {
    use super::{GeectlObsGateway, ObsGateway};
    use crate::http::FakeHttpClient;
    // The adapter past candidate_cells: results and binary
    // listings over fake HTTP. A valid cell yields its
    // installable binaries complete; a source-only cell and
    // a malformed RPM name are incomplete evidence, never a
    // silently smaller candidate set. The published search
    // preserves package attribution and reports the
    // checked leaf's completeness verdict.
    let results = "<resultlist state=\"abc\"><result project=\"home:alice:branches:foo\" repository=\"openSUSE_Factory\" arch=\"x86_64\" code=\"published\" state=\"published\"><status package=\"foo\" code=\"succeeded\"/></result></resultlist>";
    let read = |binaries: &str| {
        let http = FakeHttpClient::new()
            .with(
                "https://api.opensuse.org/build/home:alice:branches:foo/_result?package=foo&multibuild=1",
                results,
            )
            .with(
                "https://api.opensuse.org/build/home:alice:branches:foo/openSUSE_Factory/x86_64/foo",
                binaries,
            );
        let obs = crate::test_support::test_obs_client(&http);
        let gateway = GeectlObsGateway::new(&obs);
        gateway
            .candidate_binaries(
                "home:alice:branches:foo",
                "foo",
                crate::scope::ValidationContext::Devel,
                None,
            )
            .unwrap()
    };
    let valid = read(
        "<binarylist><binary filename=\"libfoo1-1.0-1.x86_64.rpm\" size=\"10\" mtime=\"1\"/><binary filename=\"foo-1.0-1.src.rpm\" size=\"10\" mtime=\"1\"/><binary filename=\"_buildenv\" size=\"10\" mtime=\"1\"/></binarylist>",
    );
    assert!(valid.complete, "{valid:?}");
    assert_eq!(valid.binaries.len(), 1, "{valid:?}");
    assert_eq!(valid.binaries[0].name, "libfoo1");
    assert_eq!(valid.binaries[0].arch, "x86_64");
    let source_only = read(
        "<binarylist><binary filename=\"foo-1.0-1.src.rpm\" size=\"10\" mtime=\"1\"/></binarylist>",
    );
    assert!(!source_only.complete, "{source_only:?}");
    assert!(source_only.binaries.is_empty(), "{source_only:?}");
    let malformed = read(
        "<binarylist><binary filename=\"libfoo1-1.0-1.x86_64.rpm\" size=\"10\" mtime=\"1\"/><binary filename=\"foo-1.0.x86_64.rpm\" size=\"10\" mtime=\"1\"/></binarylist>",
    );
    assert!(!malformed.complete, "{malformed:?}");
    assert_eq!(malformed.binaries.len(), 1, "{malformed:?}");

    let http = FakeHttpClient::new().with(
        "https://api.opensuse.org/search/published/binary/id?match=%40name%3D%27libfoo1%27%20and%20%40project%3D%27openSUSE%3AFactory%27%20and%20%40repository%3D%27standard%27",
        "<collection matches=\"2\"><binary name=\"libfoo1\" project=\"openSUSE:Factory\" repository=\"standard\" arch=\"x86_64\" package=\"bar\"/><binary name=\"libfoo1\" project=\"openSUSE:Factory\" repository=\"standard\" arch=\"aarch64\" package=\"foo:bootstrap\"/></collection>",
    );
    let obs = crate::test_support::test_obs_client(&http);
    let gateway = GeectlObsGateway::new(&obs);
    let (rows, complete) = gateway
        .published_binary_sources("openSUSE:Factory", "standard", "libfoo1")
        .unwrap();
    assert!(complete, "checked leaf proves the listing complete");
    assert_eq!(rows.len(), 2, "{rows:?}");
    assert_eq!(rows[0].source.as_deref(), Some("bar"));
    assert_eq!(rows[1].source.as_deref(), Some("foo:bootstrap"));

    // An advertised match count past the parsed rows is a
    // truncated listing: rows still read, completeness
    // does not — absence of a foreign source row is
    // unproven on it.
    let http = FakeHttpClient::new().with(
        "https://api.opensuse.org/search/published/binary/id?match=%40name%3D%27libfoo1%27%20and%20%40project%3D%27openSUSE%3AFactory%27%20and%20%40repository%3D%27standard%27",
        "<collection matches=\"3\"><binary name=\"libfoo1\" project=\"openSUSE:Factory\" repository=\"standard\" arch=\"x86_64\" package=\"bar\"/><binary name=\"libfoo1\" project=\"openSUSE:Factory\" repository=\"standard\" arch=\"aarch64\" package=\"foo:bootstrap\"/></collection>",
    );
    let obs = crate::test_support::test_obs_client(&http);
    let gateway = GeectlObsGateway::new(&obs);
    let (rows, complete) = gateway
        .published_binary_sources("openSUSE:Factory", "standard", "libfoo1")
        .unwrap();
    assert!(!complete, "truncated listing proves no absence");
    assert_eq!(rows.len(), 2, "{rows:?}");
}

/// A succeeded cell whose binary listing cannot be read
/// incompletes the candidate set beside the readable
/// cells' rows — a duplicate proven on those still
/// fails instead of the whole read collapsing to
/// Unknown — while an auth failure propagates.
#[test]
fn candidate_binaries_unread_cell_keeps_readable_rows() {
    use super::{CheckOutcome, ErrorKind, GeectlObsGateway, ObsGateway};
    use crate::http::FakeHttpClient;
    let results = "<resultlist state=\"abc\"><result project=\"home:alice:branches:foo\" repository=\"openSUSE_Factory\" arch=\"x86_64\" code=\"published\" state=\"published\"><status package=\"foo\" code=\"succeeded\"/></result><result project=\"home:alice:branches:foo\" repository=\"openSUSE_Factory\" arch=\"aarch64\" code=\"published\" state=\"published\"><status package=\"foo\" code=\"succeeded\"/></result></resultlist>";
    let read = |aarch64_status: u16| {
        let http = FakeHttpClient::new()
            .with(
                "https://api.opensuse.org/build/home:alice:branches:foo/_result?package=foo&multibuild=1",
                results,
            )
            .with(
                "https://api.opensuse.org/build/home:alice:branches:foo/openSUSE_Factory/x86_64/foo",
                "<binarylist><binary filename=\"libfoo1-1.0-1.x86_64.rpm\" size=\"10\" mtime=\"1\"/></binarylist>",
            )
            .with_status(
                "https://api.opensuse.org/build/home:alice:branches:foo/openSUSE_Factory/aarch64/foo",
                aarch64_status,
                "boom",
            );
        let obs = crate::test_support::test_obs_client(&http);
        let gateway = GeectlObsGateway::new(&obs);
        gateway.candidate_binaries(
            "home:alice:branches:foo",
            "foo",
            crate::scope::ValidationContext::Devel,
            None,
        )
    };
    let partial = read(500).unwrap();
    assert!(!partial.complete, "{partial:?}");
    assert_eq!(partial.binaries.len(), 1, "{partial:?}");
    assert_eq!(partial.binaries[0].name, "libfoo1");
    // The readable rows still prove a foreign duplicate.
    let outcome = crate::duplicated_binaries::duplicated_binaries_outcome(
        &["foo".to_string()],
        Some(&partial),
        &crate::duplicated_binaries::RepoListing::Partial(vec![
            crate::duplicated_binaries::PublishedBinaryRow {
                name: "libfoo1".to_string(),
                arch: "x86_64".to_string(),
                source: Some("bar".to_string()),
            },
        ]),
    );
    assert!(
        matches!(outcome, CheckOutcome::Fail { .. }),
        "proven foreign producer must fail on partial evidence: {outcome:?}"
    );
    let err = read(401).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::AuthFailed);
    let _ = crate::error::take_auth_rejection();
}

/// The daemon rpmcrab leg's RPM download: every judged
/// cell's listed RPMs (source RPMs included) download
/// verified against their listed sizes and digested; an
/// unread cell or a short download returns the set
/// incomplete naming why, and an auth failure
/// propagates.
#[test]
fn candidate_rpms_downloads_the_judged_cells_verified() {
    use super::{ErrorKind, GeectlObsGateway, ObsGateway};
    use crate::http::FakeHttpClient;
    let results = "<resultlist state=\"abc\"><result project=\"home:alice:branches:foo\" repository=\"openSUSE_Factory\" arch=\"x86_64\" code=\"published\" state=\"published\"><status package=\"foo\" code=\"succeeded\"/></result></resultlist>";
    let build =
        "https://api.opensuse.org/build/home:alice:branches:foo/openSUSE_Factory/x86_64/foo";
    let listing = "<binarylist><binary filename=\"foo-1.0-1.x86_64.rpm\" size=\"9\" mtime=\"1\"/><binary filename=\"foo-1.0-1.src.rpm\" size=\"9\" mtime=\"1\"/><binary filename=\"rpmlint.log\" size=\"3\" mtime=\"1\"/></binarylist>";
    let read = |http: FakeHttpClient| {
        let obs = crate::test_support::test_obs_client(&http);
        let gateway = GeectlObsGateway::new(&obs);
        let dir = crate::test_support::test_tempdir().expect("tempdir");
        let rpms = gateway.candidate_rpms(
            "home:alice:branches:foo",
            "foo",
            crate::scope::ValidationContext::Devel,
            None,
            dir.path(),
        );
        (dir, rpms)
    };
    let http = FakeHttpClient::new()
        .with(
            "https://api.opensuse.org/build/home:alice:branches:foo/_result?package=foo&multibuild=1",
            results,
        )
        .with(build, listing)
        .with(&format!("{build}/foo-1.0-1.x86_64.rpm"), "rpm-bytes")
        .with(&format!("{build}/foo-1.0-1.src.rpm"), "src-bytes");
    let (_dir, rpms) = read(http);
    let rpms = rpms.expect("complete download");
    assert!(rpms.complete, "{rpms:?}");
    assert_eq!(rpms.files.len(), 2, "{rpms:?}");
    assert_eq!(rpms.files[0].name, "foo-1.0-1.x86_64.rpm");
    assert_eq!(rpms.files[0].size, 9);
    assert_eq!(
        std::fs::read_to_string(&rpms.files[0].path).expect("staged rpm"),
        "rpm-bytes"
    );
    assert_eq!(rpms.files[1].name, "foo-1.0-1.src.rpm");
    // A short download against the listed size: the set
    // is incomplete, never judged partial.
    let http = FakeHttpClient::new()
        .with(
            "https://api.opensuse.org/build/home:alice:branches:foo/_result?package=foo&multibuild=1",
            results,
        )
        .with(build, listing)
        .with(&format!("{build}/foo-1.0-1.x86_64.rpm"), "short")
        .with(&format!("{build}/foo-1.0-1.src.rpm"), "src-bytes");
    let (_dir, rpms) = read(http);
    let rpms = rpms.expect("incomplete set reads");
    assert!(!rpms.complete, "{rpms:?}");
    assert!(
        rpms.incomplete_reason
            .as_deref()
            .is_some_and(|reason| reason.contains("listing reported 9")),
        "{rpms:?}"
    );
    // An unread listing incompletes; an auth failure
    // propagates.
    for (status, auth) in [(500, false), (401, true)] {
        let http = FakeHttpClient::new()
            .with(
                "https://api.opensuse.org/build/home:alice:branches:foo/_result?package=foo&multibuild=1",
                results,
            )
            .with_status(build, status, "boom");
        let (_dir, rpms) = read(http);
        if auth {
            assert_eq!(rpms.unwrap_err().kind(), ErrorKind::AuthFailed);
            let _ = crate::error::take_auth_rejection();
        } else {
            let rpms = rpms.expect("incomplete set reads");
            assert!(!rpms.complete, "{rpms:?}");
            assert!(rpms.files.is_empty(), "{rpms:?}");
        }
    }
}

/// The production installcheck adapter through fake
/// HTTP: geectl's mapped merged-repo read (candidate
/// results, listing, fileinfo, RPM header download,
/// target repodata) converted by the gateway must keep
/// the source binding and completeness the judge keys
/// on — a source producing only a differently named
/// binary still binds, the clean snapshot passes, and a
/// cell that lost completeness or judged scope reads
/// Unknown, never Pass. The candidate cell is the
/// branch shape: built in `openSUSE_Tumbleweed`, mapped
/// into `openSUSE:Factory`/`standard`, and the converted
/// cell names both repositories. The byte bodies (RPM
/// header, zstd primary) ride a wrapper over the fake:
/// the canned-body fake serves text only.
#[test]
fn merged_repo_cells_adapter_binds_source_and_passes_clean() {
    use super::{BTreeMap, CheckOutcome, ErrorKind, GeectlError, GeectlObsGateway, ObsGateway};
    use crate::http::FakeHttpClient;
    use sha2::Digest as _;

    struct ByteFake {
        inner: FakeHttpClient,
        bytes: BTreeMap<String, Vec<u8>>,
    }
    impl ByteFake {
        fn serve_file(
            &self,
            url: &str,
            path: &std::path::Path,
            max_bytes: u64,
            over_cap: ErrorKind,
        ) -> Result<u64, GeectlError> {
            // One write path for the uncapped, capped and
            // mirror downloads, like the real transport:
            // over the cap refuses before the file is
            // created (the caller names the kind: capped is
            // `ContentTooLarge`, mirror is `ServerError`),
            // and the file is created exclusively instead
            // of overwritten.
            let body = self.bytes.get(url).ok_or_else(|| {
                GeectlError::new(ErrorKind::NotFound, format!("no canned bytes for {url}"))
            })?;
            if body.len() as u64 > max_bytes {
                return Err(GeectlError::new(
                    over_cap,
                    format!("response body exceeds the {max_bytes}-byte cap"),
                ));
            }
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(path)
                .map_err(|e| {
                    // Existing destination is
                    // `AlreadyExists`, like the real
                    // transport and the shared fake path.
                    let kind = if e.kind() == std::io::ErrorKind::AlreadyExists {
                        ErrorKind::AlreadyExists
                    } else {
                        ErrorKind::InternalError
                    };
                    GeectlError::new(kind, format!("cannot create {}: {e}", path.display()))
                })?;
            use std::io::Write;
            file.write_all(body).map_err(|e| {
                GeectlError::new(
                    ErrorKind::InternalError,
                    format!("cannot write {}: {e}", path.display()),
                )
            })?;
            Ok(body.len() as u64)
        }
    }
    impl geectl::http::HttpClient for ByteFake {
        fn get(&self, url: &str) -> Result<String, GeectlError> {
            self.inner.get(url)
        }
        fn get_with(
            &self,
            url: &str,
            credentials: &geectl::auth::Credentials,
        ) -> Result<String, GeectlError> {
            self.inner.get_with(url, credentials)
        }
        fn get_bytes(
            &self,
            url: &str,
            credentials: &geectl::auth::Credentials,
        ) -> Result<Vec<u8>, GeectlError> {
            match self.bytes.get(url) {
                Some(body) => Ok(body.clone()),
                None => self.inner.get_bytes(url, credentials),
            }
        }
        fn get_to_file(
            &self,
            url: &str,
            credentials: &geectl::auth::Credentials,
            path: &std::path::Path,
        ) -> Result<u64, GeectlError> {
            if self.bytes.contains_key(url) {
                self.serve_file(url, path, u64::MAX, ErrorKind::ContentTooLarge)
            } else {
                self.inner.get_to_file(url, credentials, path)
            }
        }
        fn get_to_file_capped(
            &self,
            url: &str,
            _credentials: &geectl::auth::Credentials,
            path: &std::path::Path,
            max_bytes: u64,
        ) -> Result<u64, GeectlError> {
            self.serve_file(url, path, max_bytes, ErrorKind::ContentTooLarge)
        }
        fn get_to_file_mirror(
            &self,
            url: &str,
            _credentials: &geectl::auth::Credentials,
            path: &std::path::Path,
            max_bytes: u64,
        ) -> Result<u64, GeectlError> {
            self.serve_file(url, path, max_bytes, ErrorKind::ServerError)
        }
        fn post(
            &self,
            url: &str,
            body: &str,
            credentials: &geectl::auth::Credentials,
        ) -> Result<String, GeectlError> {
            self.inner.post(url, body, credentials)
        }
        fn post_json(&self, url: &str, body: &str) -> Result<String, GeectlError> {
            self.inner.post_json(url, body)
        }
        fn post_json_with(
            &self,
            url: &str,
            body: &str,
            credentials: &geectl::auth::Credentials,
        ) -> Result<String, GeectlError> {
            self.inner.post_json_with(url, body, credentials)
        }
        fn put_json_with(
            &self,
            url: &str,
            body: &str,
            credentials: &geectl::auth::Credentials,
        ) -> Result<String, GeectlError> {
            self.inner.put_json_with(url, body, credentials)
        }
        fn patch_json_with(
            &self,
            url: &str,
            body: &str,
            credentials: &geectl::auth::Credentials,
        ) -> Result<String, GeectlError> {
            self.inner.patch_json_with(url, body, credentials)
        }
        fn post_text(
            &self,
            url: &str,
            body: &str,
            credentials: &geectl::auth::Credentials,
        ) -> Result<String, GeectlError> {
            self.inner.post_text(url, body, credentials)
        }
        fn put(
            &self,
            url: &str,
            body: &str,
            credentials: &geectl::auth::Credentials,
        ) -> Result<String, GeectlError> {
            self.inner.put(url, body, credentials)
        }
        fn put_file(
            &self,
            url: &str,
            body: &str,
            credentials: &geectl::auth::Credentials,
        ) -> Result<String, GeectlError> {
            self.inner.put_file(url, body, credentials)
        }
        fn delete(
            &self,
            url: &str,
            credentials: &geectl::auth::Credentials,
        ) -> Result<String, GeectlError> {
            self.inner.delete(url, credentials)
        }
        fn delete_json_with(
            &self,
            url: &str,
            body: &str,
            credentials: &geectl::auth::Credentials,
        ) -> Result<String, GeectlError> {
            self.inner.delete_json_with(url, body, credentials)
        }
    }

    // A minimal RPM: lead, empty signature header, main
    // header with identity, provides and file tags. The
    // candidate (1.0, two files) and the co-owning target
    // row (0.9, the one repodata file) share the shape:
    // geectl 0.5.6 fills co-owner file identity from the
    // target RPM header, so the target row's bytes ride
    // the fake too and its pkgid must verify.
    fn libfoo_rpm(version: &str, basenames: &[&str]) -> Vec<u8> {
        let mut store: Vec<u8> = Vec::new();
        let mut entries: Vec<(u32, u32, u32, u32)> = Vec::new();
        fn put_string(
            store: &mut Vec<u8>,
            entries: &mut Vec<(u32, u32, u32, u32)>,
            tag: u32,
            value: &str,
        ) {
            let offset = store.len() as u32;
            store.extend_from_slice(value.as_bytes());
            store.push(0);
            entries.push((tag, 6, offset, 1));
        }
        fn put_array(
            store: &mut Vec<u8>,
            entries: &mut Vec<(u32, u32, u32, u32)>,
            tag: u32,
            values: &[&str],
        ) {
            let offset = store.len() as u32;
            for value in values {
                store.extend_from_slice(value.as_bytes());
                store.push(0);
            }
            entries.push((tag, 8, offset, values.len() as u32));
        }
        put_string(&mut store, &mut entries, 1000, "libfoo1");
        put_string(&mut store, &mut entries, 1001, version);
        put_string(&mut store, &mut entries, 1002, "1");
        put_string(&mut store, &mut entries, 1022, "x86_64");
        put_array(
            &mut store,
            &mut entries,
            1047,
            &["libfoo1", "libfoo.so.1()(64bit)"],
        );
        put_array(&mut store, &mut entries, 1117, basenames);
        put_array(&mut store, &mut entries, 1118, &["/usr/lib64/"]);
        // DIRINDEXES (int32), FILEMODES (int16), FILEFLAGS (int32).
        while !store.len().is_multiple_of(4) {
            store.push(0);
        }
        let count = basenames.len() as u32;
        let offset = store.len() as u32;
        for _ in basenames {
            store.extend_from_slice(&0i32.to_be_bytes());
        }
        entries.push((1116, 4, offset, count));
        let offset = store.len() as u32;
        for at in 0..basenames.len() {
            let mode: u16 = if at == 0 { 0o100644 } else { 0o040755 };
            store.extend_from_slice(&(mode as i16).to_be_bytes());
        }
        entries.push((1030, 3, offset, count));
        while !store.len().is_multiple_of(4) {
            store.push(0);
        }
        let offset = store.len() as u32;
        for _ in basenames {
            store.extend_from_slice(&0i32.to_be_bytes());
        }
        entries.push((1037, 4, offset, count));
        let blank = vec![""; basenames.len()];
        let root = vec!["root"; basenames.len()];
        let mut digests = vec![""; basenames.len()];
        digests[0] = "aaa111";
        put_array(&mut store, &mut entries, 1036, &blank);
        put_array(&mut store, &mut entries, 1039, &root);
        put_array(&mut store, &mut entries, 1040, &root);
        put_array(&mut store, &mut entries, 1035, &digests);
        let write_header = |out: &mut Vec<u8>, entries: &[(u32, u32, u32, u32)], store: &[u8]| {
            out.extend_from_slice(&[0x8e, 0xad, 0xe8, 0x01, 0, 0, 0, 0]);
            out.extend_from_slice(&(entries.len() as u32).to_be_bytes());
            out.extend_from_slice(&(store.len() as u32).to_be_bytes());
            for (tag, typ, offset, count) in entries {
                out.extend_from_slice(&tag.to_be_bytes());
                out.extend_from_slice(&typ.to_be_bytes());
                out.extend_from_slice(&offset.to_be_bytes());
                out.extend_from_slice(&count.to_be_bytes());
            }
            out.extend_from_slice(store);
        };
        let mut out = vec![0xed, 0xab, 0xee, 0xdb];
        out.resize(96, 0);
        write_header(&mut out, &[], &[]);
        write_header(&mut out, &entries, &store);
        out.extend_from_slice(&[0u8; 8]);
        out
    }

    let target_rpm = libfoo_rpm("0.9", &["libfoo.so.1"]);
    let target_pkgid = sha2::Sha256::digest(&target_rpm)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    let primary = format!(
        concat!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>",
            "<metadata xmlns=\"http://linux.duke.edu/metadata/common\" xmlns:rpm=\"http://linux.duke.edu/metadata/rpm\" packages=\"3\">",
            "<package type=\"rpm\"><name>libfoo1</name><arch>x86_64</arch>",
            "<version epoch=\"0\" ver=\"0.9\" rel=\"1\"/>",
            "<checksum type=\"sha256\" pkgid=\"YES\">{}</checksum>",
            "<location href=\"x86_64/libfoo1-0.9-1.x86_64.rpm\"/>",
            "<format><rpm:provides><rpm:entry name=\"libfoo1\" flags=\"EQ\" epoch=\"0\" ver=\"0.9\" rel=\"1\"/><rpm:entry name=\"libfoo.so.1()(64bit)\"/></rpm:provides>",
            "<file>/usr/lib64/libfoo.so.1</file></format></package>",
            "<package type=\"rpm\"><name>glibc</name><arch>x86_64</arch>",
            "<version epoch=\"0\" ver=\"2.40\" rel=\"1\"/>",
            "<checksum type=\"sha256\" pkgid=\"YES\">bbb</checksum>",
            "<location href=\"x86_64/glibc-2.40-1.x86_64.rpm\"/>",
            "<format><rpm:provides><rpm:entry name=\"glibc\" flags=\"EQ\" epoch=\"0\" ver=\"2.40\" rel=\"1\"/><rpm:entry name=\"libc.so.6()(64bit)\"/></rpm:provides></format></package>",
            "<package type=\"rpm\"><name>bar</name><arch>x86_64</arch>",
            "<version epoch=\"0\" ver=\"3.0\" rel=\"1\"/>",
            "<checksum type=\"sha256\" pkgid=\"YES\">ccc</checksum>",
            "<location href=\"x86_64/bar-3.0-1.x86_64.rpm\"/>",
            "<format><rpm:provides><rpm:entry name=\"bar\" flags=\"EQ\" epoch=\"0\" ver=\"3.0\" rel=\"1\"/></rpm:provides>",
            "<rpm:requires><rpm:entry name=\"libfoo.so.1()(64bit)\"/></rpm:requires></format></package>",
            "</metadata>"
        ),
        target_pkgid
    );
    let filelists = format!(
        concat!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>",
            "<filelists xmlns=\"http://linux.duke.edu/metadata/filelists\" packages=\"3\">",
            "<package pkgid=\"{}\" name=\"libfoo1\" arch=\"x86_64\"><version epoch=\"0\" ver=\"0.9\" rel=\"1\"/>",
            "<file>/usr/lib64/libfoo.so.1</file></package>",
            "<package pkgid=\"bbb\" name=\"glibc\" arch=\"x86_64\"><version epoch=\"0\" ver=\"2.40\" rel=\"1\"/>",
            "<file>/usr/lib64/libc.so.6</file></package>",
            "<package pkgid=\"ccc\" name=\"bar\" arch=\"x86_64\"><version epoch=\"0\" ver=\"3.0\" rel=\"1\"/>",
            "<file>/usr/bin/bar</file></package>",
            "</filelists>"
        ),
        target_pkgid
    );
    let primary_zst = zstd::stream::encode_all(primary.as_bytes(), 3).unwrap();
    let sha512 = |bytes: &[u8]| {
        sha2::Sha512::digest(bytes)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    };
    let repomd = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><repomd xmlns=\"http://linux.duke.edu/metadata/repo\"><revision>1700000000</revision><data type=\"primary\"><checksum type=\"sha512\">{}</checksum><location href=\"repodata/abc-primary.xml.zst\"/><size>{}</size></data><data type=\"filelists\"><checksum type=\"sha512\">{}</checksum><location href=\"repodata/abc-filelists.xml\"/><size>{}</size></data></repomd>",
        sha512(&primary_zst),
        primary_zst.len(),
        sha512(filelists.as_bytes()),
        filelists.len()
    );
    let base = "https://download.example.com/tumbleweed/repo/oss";
    let http = ByteFake {
        inner: FakeHttpClient::new()
            .with(
                "https://api.opensuse.org/build/home:alice/_result?package=foo&multibuild=1&locallink=1",
                "<resultlist state=\"abc\"><result project=\"home:alice\" repository=\"openSUSE_Tumbleweed\" arch=\"x86_64\" code=\"published\" state=\"published\"><status package=\"foo\" code=\"succeeded\"/></result></resultlist>",
            )
            .with(
                "https://api.opensuse.org/build/home:alice/openSUSE_Tumbleweed/x86_64/foo",
                "<binarylist><binary filename=\"libfoo1-1.0-1.x86_64.rpm\" size=\"1000\" mtime=\"1\"/><binary filename=\"foo-1.0-1.src.rpm\" size=\"100\" mtime=\"1\"/></binarylist>",
            )
            .with(
                "https://api.opensuse.org/build/home:alice/openSUSE_Tumbleweed/x86_64/foo/libfoo1-1.0-1.x86_64.rpm?view=fileinfo&withfilelist=1",
                "<fileinfo filename=\"libfoo1-1.0-1.x86_64.rpm\"><name>libfoo1</name><version>1.0</version><release>1</release><arch>x86_64</arch><provides>libfoo1 = 1.0-1</provides><provides>libfoo.so.1()(64bit)</provides><requires>libc.so.6()(64bit)</requires><filelist>/usr/lib64/libfoo.so.1</filelist><filelist>/usr/lib64/libfoo</filelist></fileinfo>",
            )
            .with(
                "https://api.opensuse.org/source/openSUSE:Factory/_meta",
                "<project name=\"openSUSE:Factory\"><repository name=\"standard\"><path project=\"openSUSE:Factory\" repository=\"dod\"/><arch>x86_64</arch></repository><repository name=\"dod\"><download arch=\"x86_64\" url=\"https://download.example.com/tumbleweed/repo/oss\" repotype=\"rpmmd\"/><arch>x86_64</arch></repository></project>",
            ),
        bytes: BTreeMap::from([
            (
                "https://api.opensuse.org/build/home:alice/openSUSE_Tumbleweed/x86_64/foo/libfoo1-1.0-1.x86_64.rpm"
                    .to_string(),
                libfoo_rpm("1.0", &["libfoo.so.1", "libfoo"]),
            ),
            (
                format!("{base}/x86_64/libfoo1-0.9-1.x86_64.rpm"),
                target_rpm,
            ),
            (format!("{base}/repodata/repomd.xml"), repomd.into_bytes()),
            (format!("{base}/repodata/abc-primary.xml.zst"), primary_zst),
            (
                format!("{base}/repodata/abc-filelists.xml"),
                filelists.as_bytes().to_vec(),
            ),
        ]),
    };
    let obs = crate::test_support::test_obs_client(&http);
    let gateway = GeectlObsGateway::new(&obs);
    let mappings = vec![crate::installcheck::RepoCellMapping {
        candidate_repository: "openSUSE_Tumbleweed".to_string(),
        arch: "x86_64".to_string(),
        target_project: "openSUSE:Factory".to_string(),
        target_repository: "standard".to_string(),
    }];
    let cells = gateway
        .merged_repo_cells("home:alice", "foo", &mappings)
        .unwrap();
    assert_eq!(cells.len(), 1, "{cells:?}");
    let cell = &cells[0];
    // Source binding is the queried source, not a binary
    // name: foo produces only libfoo1 here.
    assert_eq!(cell.project, "openSUSE:Factory");
    assert_eq!(cell.source_package, "foo");
    assert_eq!(cell.repository, "openSUSE_Tumbleweed");
    assert_eq!(cell.target_repository, "standard");
    assert_eq!(cell.arch, "x86_64");
    assert!(cell.complete, "completeness carried whole: {cell:?}");
    assert!(cell.judged, "judged scope carried whole: {cell:?}");
    assert_eq!(cell.candidate.len(), 1, "{cell:?}");
    assert_eq!(cell.candidate[0].name, "libfoo1");
    assert_eq!(cell.candidate[0].evr, "1.0-1");
    let file = &cell.candidate[0].files[0];
    assert_eq!(file.path, "/usr/lib64/libfoo.so.1");
    assert!(!file.is_dir && !file.ghost, "{file:?}");
    assert_eq!(file.digest.as_deref(), Some("aaa111"));
    assert_eq!(file.mode.as_deref(), Some("100644"));
    assert_eq!(file.owner.as_deref(), Some("root"));
    assert_eq!(cell.target.len(), 3, "{cell:?}");
    // The co-owning target row carries the per-file
    // identity geectl read from its RPM header, not the
    // repodata-only row: same digest, mode and owner as
    // the candidate file it co-owns.
    let target = cell
        .target
        .iter()
        .find(|binary| binary.name == "libfoo1")
        .expect("target libfoo1 row");
    assert_eq!(target.files.len(), 1, "{target:?}");
    assert_eq!(target.files[0].path, "/usr/lib64/libfoo.so.1");
    assert_eq!(target.files[0].digest.as_deref(), Some("aaa111"));
    assert_eq!(target.files[0].mode.as_deref(), Some("100644"));
    assert_eq!(target.files[0].owner.as_deref(), Some("root"));
    let identity = cell.target_identity.as_ref().expect("identity carried");
    assert_eq!(identity.project, "openSUSE:Factory");
    assert_eq!(identity.repository, "standard");
    assert_eq!(identity.arch, "x86_64");
    assert_eq!(identity.sources.len(), 1, "{identity:?}");
    assert_eq!(
        identity.sources[0].url,
        "https://download.example.com/tumbleweed/repo/oss"
    );
    assert_eq!(
        identity.sources[0].repomd_revision.as_deref(),
        Some("1700000000")
    );
    assert_eq!(identity.sources[0].primary_checksum.algorithm, "sha512");
    assert_eq!(identity.sources[0].filelists_checksum.algorithm, "sha512");
    assert!(!identity.sources[0].primary_checksum.value.is_empty());
    assert!(crate::installcheck::snapshot_bound(
        &cells, &mappings, "foo"
    ));
    assert_eq!(
        crate::installcheck::installcheck_outcome(Some(&cells)),
        CheckOutcome::Pass
    );
    // Lost completeness or judged scope must fail: the
    // same converted cell, either flag dropped, reads
    // Unknown and unbound, never the clean Pass above.
    let mut incomplete = cells.clone();
    incomplete[0].complete = false;
    assert!(matches!(
        crate::installcheck::installcheck_outcome(Some(&incomplete)),
        CheckOutcome::Unknown { .. }
    ));
    let mut unjudged = cells.clone();
    unjudged[0].judged = false;
    assert!(!crate::installcheck::snapshot_bound(
        &unjudged, &mappings, "foo"
    ));
    assert!(matches!(
        crate::installcheck::installcheck_outcome(Some(&unjudged)),
        CheckOutcome::Unknown { .. }
    ));
}

#[test]
fn candidate_cells_judge_only_the_build_legs_scope() {
    use super::{BuildResults, candidate_cells};
    use crate::scope::ValidationContext;
    fn cell(
        repo: &str,
        arch: &str,
        code: &str,
        pkg: &str,
        status: &str,
        dirty: bool,
    ) -> geectl::obs::BuildResult {
        geectl::obs::BuildResult {
            project: "home:u:branches:foo".to_string(),
            repository: repo.to_string(),
            arch: arch.to_string(),
            code: code.to_string(),
            state: code.to_string(),
            dirty,
            details: None,
            statuses: vec![geectl::obs::PackageBuildStatus {
                package: pkg.to_string(),
                code: status.to_string(),
                details: None,
            }],
        }
    }
    let results = BuildResults {
        state: None,
        results: vec![
            // Judged devel cell, succeeded: read.
            cell(
                "openSUSE_Factory",
                "x86_64",
                "published",
                "foo",
                "succeeded",
                false,
            ),
            // Out-of-scope repository failed: neither read
            // nor incomplete.
            cell(
                "openSUSE_Leap_15.6",
                "x86_64",
                "published",
                "foo",
                "failed",
                false,
            ),
            // Judged flavor locked: incomplete, not read.
            cell(
                "openSUSE_Factory",
                "aarch64",
                "published",
                "foo:bootstrap",
                "locked",
                false,
            ),
        ],
    };
    let (cells, complete) = candidate_cells(
        &results,
        "home:u:branches:foo",
        "foo",
        ValidationContext::Devel,
        None,
    );
    assert_eq!(cells.len(), 1, "{cells:?}");
    assert!(!complete);
    // Without the locked flavor the same matrix is complete.
    let results = BuildResults {
        state: None,
        results: results.results[..2].to_vec(),
    };
    let (cells, complete) = candidate_cells(
        &results,
        "home:u:branches:foo",
        "foo",
        ValidationContext::Devel,
        None,
    );
    assert_eq!(cells.len(), 1);
    assert!(complete);
    // Maintenance judges the specified repository only: a
    // failed cell elsewhere does not incomplete the set, a
    // dirty succeeded cell in it does.
    let results = BuildResults {
        state: None,
        results: vec![
            cell(
                "SUSE_SLE-15-SP6_Update",
                "x86_64",
                "published",
                "foo",
                "succeeded",
                false,
            ),
            cell("standard", "x86_64", "published", "foo", "failed", false),
        ],
    };
    let (cells, complete) = candidate_cells(
        &results,
        "home:u:branches:foo",
        "foo",
        ValidationContext::Maintenance,
        Some("SUSE_SLE-15-SP6_Update"),
    );
    assert_eq!(cells.len(), 1);
    assert!(complete);
    let results = BuildResults {
        state: None,
        results: vec![cell(
            "SUSE_SLE-15-SP6_Update",
            "x86_64",
            "published",
            "foo",
            "succeeded",
            true,
        )],
    };
    let (cells, complete) = candidate_cells(
        &results,
        "home:u:branches:foo",
        "foo",
        ValidationContext::Maintenance,
        Some("SUSE_SLE-15-SP6_Update"),
    );
    assert!(cells.is_empty());
    assert!(!complete);
    // Absent status, dirty excluded, and conflicting
    // duplicate statuses are incomplete evidence beside a
    // succeeded judged cell.
    for results in [
        vec![
            cell(
                "openSUSE_Factory",
                "x86_64",
                "published",
                "foo",
                "succeeded",
                false,
            ),
            cell(
                "openSUSE_Factory",
                "aarch64",
                "published",
                "other",
                "succeeded",
                false,
            ),
        ],
        vec![
            cell(
                "openSUSE_Factory",
                "x86_64",
                "published",
                "foo",
                "succeeded",
                false,
            ),
            cell(
                "openSUSE_Factory",
                "aarch64",
                "published",
                "foo",
                "excluded",
                true,
            ),
        ],
        vec![
            cell(
                "openSUSE_Factory",
                "x86_64",
                "published",
                "foo",
                "succeeded",
                false,
            ),
            cell(
                "openSUSE_Factory",
                "x86_64",
                "published",
                "foo",
                "excluded",
                false,
            ),
        ],
        // Unsettled-repository excluded is stale evidence.
        vec![
            cell(
                "openSUSE_Factory",
                "x86_64",
                "published",
                "foo",
                "succeeded",
                false,
            ),
            cell(
                "openSUSE_Factory",
                "aarch64",
                "blocked",
                "foo",
                "excluded",
                false,
            ),
        ],
        // Same status, differing dirty flag: conflicting
        // duplicate evidence, never first-wins.
        vec![
            cell(
                "openSUSE_Factory",
                "x86_64",
                "published",
                "foo",
                "succeeded",
                false,
            ),
            cell(
                "openSUSE_Factory",
                "x86_64",
                "published",
                "foo",
                "succeeded",
                true,
            ),
        ],
        // Same status and dirty flag, differing repository
        // code: conflicting duplicate evidence.
        vec![
            cell(
                "openSUSE_Factory",
                "x86_64",
                "published",
                "foo",
                "succeeded",
                false,
            ),
            cell(
                "openSUSE_Factory",
                "x86_64",
                "blocked",
                "foo",
                "succeeded",
                false,
            ),
        ],
    ] {
        let results = BuildResults {
            state: None,
            results,
        };
        let (_cells, complete) = candidate_cells(
            &results,
            "home:u:branches:foo",
            "foo",
            ValidationContext::Devel,
            None,
        );
        assert!(!complete, "{results:?}");
    }
    // A skipped repository row (disabled, broken or
    // excluded repository state) beside a succeeded row
    // of the same repository/arch/package conflicts in
    // either order: the succeeded cell is not trusted
    // and the set is incomplete. Alone on another arch
    // it vanishes and the succeeded cell stands complete.
    for skipped_code in ["disabled", "broken", "excluded"] {
        for results in [
            vec![
                cell(
                    "openSUSE_Factory",
                    "x86_64",
                    "published",
                    "foo",
                    "succeeded",
                    false,
                ),
                cell(
                    "openSUSE_Factory",
                    "x86_64",
                    skipped_code,
                    "foo",
                    "succeeded",
                    false,
                ),
            ],
            vec![
                cell(
                    "openSUSE_Factory",
                    "x86_64",
                    skipped_code,
                    "foo",
                    "excluded",
                    false,
                ),
                cell(
                    "openSUSE_Factory",
                    "x86_64",
                    "published",
                    "foo",
                    "succeeded",
                    false,
                ),
            ],
        ] {
            let results = BuildResults {
                state: None,
                results,
            };
            let (cells, complete) = candidate_cells(
                &results,
                "home:u:branches:foo",
                "foo",
                ValidationContext::Devel,
                None,
            );
            assert!(!complete, "{skipped_code}: {results:?}");
            assert!(cells.is_empty(), "{skipped_code}: {cells:?}");
        }
        let results = BuildResults {
            state: None,
            results: vec![
                cell(
                    "openSUSE_Factory",
                    "x86_64",
                    "published",
                    "foo",
                    "succeeded",
                    false,
                ),
                cell(
                    "openSUSE_Factory",
                    "aarch64",
                    skipped_code,
                    "foo",
                    "excluded",
                    false,
                ),
            ],
        };
        let (cells, complete) = candidate_cells(
            &results,
            "home:u:branches:foo",
            "foo",
            ValidationContext::Devel,
            None,
        );
        assert!(complete, "{skipped_code} alone vanishes: {results:?}");
        assert_eq!(cells.len(), 1);
    }
}
