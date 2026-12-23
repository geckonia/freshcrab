//! The gate stamp identity producer: capture the expanded
//! identity a stamped gate tree judged, typed, inside freshcrab.
//!
//! The gate tree key drops `_link` and `_service:*`, so it cannot
//! see a link retarget or a service rerun after the gate stamps.
//! The stamp identity names that expansion: `source_revs`
//! (`{<package>: <expanded srcmd5>}`, the OBS arms) or
//! `gitea_head_sha` (the fork head commit, `maintenance-gitea`),
//! captured when the gate stamps and carried beside the tree.
//! The packaging skill's gate.sh stamps the tree only; this
//! producer is the one capture rule, run by the worker through
//! the `gate-stamp-identity` CLI leaf at stamp time and again at
//! the freeze, and judged against the daemon's own capture at
//! collect (see `StampIdentity` in `queue`).
//!
//! An identity is proven only by the bracket: plain, expanded,
//! plain, expanded listing reads of the branch package. The
//! plain listing's own `srcmd5` is the unexpanded revision — a
//! link retarget or service rerun leaves it standing while the
//! expansion moves — so the plain listing itself must name the
//! expanded identity (`link_xsrcmd5` / service `xsrcmd5`, a
//! digest) for a linked or serviced package, every binding leg
//! (`link_lsrcmd5` / service `lsrcmd5`) must name the plain
//! revision, and every expanded-identity leg must name the final
//! expanded `srcmd5`, or the listings name two expansions. The
//! expanded files but `_link` and `_service:*` must hash to the
//! stamped tree exactly: an uncommitted tree, a moved source, a
//! malformed or failed read stamps no identity, never a guessed
//! one — `{}` plus the reason. The first failed read stops the
//! capture; nothing is retried.

use std::collections::BTreeMap;

use geectl::error::GeectlError;
use geectl::obs::{DirectoryListing, ServiceCode};
use serde::Serialize;

use crate::digest::is_gate_tree_key;
use crate::obs_gateway::{is_commit_sha, is_srcmd5_digest, service_settled};
use crate::queue::QueueEntry;

/// One stamp identity capture: the identity, or `{}` / `null`
/// plus why no identity could be proven. Serializes as the
/// `gate-stamp-identity` leaf's JSON document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StampIdentityCapture {
    /// `{<package>: <expanded srcmd5>}` on the OBS arms when
    /// proven, `{}` otherwise and on `maintenance-gitea`.
    pub source_revs: BTreeMap<String, String>,
    /// The fork head commit on `maintenance-gitea` when proven,
    /// `null` otherwise and on the OBS arms.
    pub gitea_head_sha: Option<String>,
    /// Why no identity could be proven; `null` when one was.
    pub reason: Option<String>,
}

impl StampIdentityCapture {
    /// A capture that proved no identity: `{}` / `null` plus why.
    pub fn unproven(reason: String) -> Self {
        StampIdentityCapture {
            source_revs: BTreeMap::new(),
            gitea_head_sha: None,
            reason: Some(reason),
        }
    }

    /// True when the capture proved an identity on either arm.
    pub fn proven(&self) -> bool {
        self.reason.is_none()
    }

    /// The capture as the leaf's one-line JSON document.
    pub fn to_json(&self) -> String {
        serde_json::to_string(self).expect("a stamp identity capture always serializes")
    }
}

/// One listing read for the stamp identity, normalized: the
/// srcmd5, the files as name -> md5, the link/service identity
/// legs, and whether the expansion floats (a `_link`, a
/// `_service` or `_service:*` entry, a linkinfo or serviceinfo,
/// or any identity leg named). Digests are lowercased, so the
/// bracket compares case-insensitively like every identity leg.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ListingIdentity {
    srcmd5: String,
    files: BTreeMap<String, String>,
    link_lsrcmd5: Option<String>,
    link_xsrcmd5: Option<String>,
    service_lsrcmd5: Option<String>,
    service_xsrcmd5: Option<String>,
    service_code: Option<ServiceCode>,
    floats: bool,
}

/// Normalize one listing, or `None` when it is malformed or
/// carries an error: no srcmd5 digest, a link or service error,
/// a service code other than `succeeded`, an identity leg that
/// is not a digest, or a duplicated, path-like, or md5-less
/// entry proves no identity.
fn listing_identity(listing: &DirectoryListing) -> Option<ListingIdentity> {
    let srcmd5 = listing
        .srcmd5
        .as_deref()
        .filter(|srcmd5| is_srcmd5_digest(srcmd5))?
        .to_ascii_lowercase();
    if listing.link_error.is_some() {
        return None;
    }
    let service = listing.serviceinfo.as_ref();
    if !service_settled(listing) {
        return None;
    }
    let leg = |value: Option<&str>| -> Option<Option<String>> {
        match value {
            None => Some(None),
            Some(digest) if is_srcmd5_digest(digest) => Some(Some(digest.to_ascii_lowercase())),
            Some(_) => None,
        }
    };
    let link_lsrcmd5 = leg(listing.link_lsrcmd5.as_deref())?;
    let link_xsrcmd5 = leg(listing.link_xsrcmd5.as_deref())?;
    let service_lsrcmd5 = leg(service.and_then(|service| service.lsrcmd5.as_deref()))?;
    let service_xsrcmd5 = leg(service.and_then(|service| service.xsrcmd5.as_deref()))?;
    let mut files = BTreeMap::new();
    for entry in &listing.entries {
        if entry.name.is_empty() || entry.name.contains('/') {
            return None;
        }
        let md5 = entry.md5.as_deref().filter(|md5| is_srcmd5_digest(md5))?;
        if files
            .insert(entry.name.clone(), md5.to_ascii_lowercase())
            .is_some()
        {
            return None;
        }
    }
    let floats = listing.link_present
        || listing.linkinfo.is_some()
        || service.is_some()
        || files
            .keys()
            .any(|name| name == "_link" || name == "_service" || name.starts_with("_service:"))
        || link_lsrcmd5.is_some()
        || link_xsrcmd5.is_some()
        || service_lsrcmd5.is_some()
        || service_xsrcmd5.is_some();
    Some(ListingIdentity {
        srcmd5,
        files,
        link_lsrcmd5,
        link_xsrcmd5,
        service_lsrcmd5,
        service_xsrcmd5,
        service_code: service.map(|service| service.code),
        floats,
    })
}

/// Capture the OBS-arm stamp identity for `project`/`package`
/// against the stamped gate `tree` key, reading the plain
/// (`false`) and expanded (`true`) listings through `read` in
/// bracket order: plain, expanded, plain, expanded. The first
/// failed or malformed read stops the capture.
pub fn capture_obs_stamp_identity(
    project: &str,
    package: &str,
    tree: &str,
    read: &mut dyn FnMut(bool) -> Result<DirectoryListing, GeectlError>,
) -> StampIdentityCapture {
    if !is_gate_tree_key(tree) {
        return StampIdentityCapture::unproven(format!(
            "the stamped tree {tree:?} is not a gate tree key to capture against"
        ));
    }
    let mut reads = Vec::with_capacity(4);
    for expand in [false, true, false, true] {
        let listing = match read(expand) {
            Ok(listing) => listing,
            Err(error) => {
                return StampIdentityCapture::unproven(format!(
                    "cannot read {project}/{package} through geectl (list-files{}): {error}",
                    if expand { " --expand" } else { "" }
                ));
            }
        };
        let Some(identity) = listing_identity(&listing) else {
            return StampIdentityCapture::unproven(format!(
                "the {} listing of {project}/{package} is malformed or carries an error",
                if expand { "expanded" } else { "plain" }
            ));
        };
        reads.push(identity);
    }
    let [plain, expanded, plain_again, expanded_again] =
        reads.try_into().expect("the bracket reads four listings");
    if plain != plain_again || expanded != expanded_again {
        return StampIdentityCapture::unproven(format!(
            "{project}/{package} moved during the capture"
        ));
    }
    let plain_src = &plain.srcmd5;
    let expanded_src = &expanded.srcmd5;
    // Every binding leg must name the plain revision, or the
    // expansion belongs to another revision than the one whose
    // files stamp the tree.
    for read in [&plain, &expanded] {
        for leg in [&read.link_lsrcmd5, &read.service_lsrcmd5] {
            if leg.as_ref().is_some_and(|leg| leg != plain_src) {
                return StampIdentityCapture::unproven(format!(
                    "the expansion of {project}/{package} belongs to another revision"
                ));
            }
        }
    }
    // An expanded listing carrying no binding evidences the
    // plain revision only by its expanded identity equalling it.
    if expanded.link_lsrcmd5.is_none()
        && expanded.service_lsrcmd5.is_none()
        && expanded_src != plain_src
    {
        return StampIdentityCapture::unproven(format!(
            "the expanded listing of {project}/{package} binds to no revision"
        ));
    }
    // A floating expansion pins only when the plain listing
    // itself names the expanded identity: an unnamed identity
    // would vacuously agree with a retarget or rerun before the
    // first expanded read, which the bracket alone cannot see.
    if (plain.floats || expanded.floats)
        && plain.link_xsrcmd5.is_none()
        && plain.service_xsrcmd5.is_none()
    {
        return StampIdentityCapture::unproven(format!(
            "the plain listing of {project}/{package} names no expanded identity"
        ));
    }
    // Every expanded-identity leg must name the final expanded
    // srcmd5: a link and a service naming distinct stages prove
    // no identity.
    for read in [&plain, &expanded] {
        for leg in [&read.link_xsrcmd5, &read.service_xsrcmd5] {
            if leg.as_ref().is_some_and(|leg| leg != expanded_src) {
                return StampIdentityCapture::unproven(format!(
                    "the listings of {project}/{package} name two expanded identities"
                ));
            }
        }
    }
    // The expanded files but `_link` and `_service:*` must be
    // the stamped tree exactly.
    let held: BTreeMap<String, String> = expanded
        .files
        .iter()
        .filter(|(name, _)| name.as_str() != "_link" && !name.starts_with("_service:"))
        .map(|(name, md5)| (name.clone(), md5.clone()))
        .collect();
    if !QueueEntry::gate_tree_key(&held).eq_ignore_ascii_case(tree) {
        return StampIdentityCapture::unproven(format!(
            "OBS does not hold this tree as {project}/{package} yet \
             (commit it, then rerun the gate)"
        ));
    }
    StampIdentityCapture {
        source_revs: [(package.to_string(), expanded_src.clone())]
            .into_iter()
            .collect(),
        gitea_head_sha: None,
        reason: None,
    }
}

/// Capture the `maintenance-gitea` stamp identity: the fork
/// branch head commit, read through `read_head`. A failed read
/// or a head that is not a commit SHA proves no identity.
pub fn capture_gitea_stamp_identity(
    owner: &str,
    repo: &str,
    branch: &str,
    read_head: &mut dyn FnMut() -> Result<String, GeectlError>,
) -> StampIdentityCapture {
    match read_head() {
        Ok(head) if is_commit_sha(&head) => StampIdentityCapture {
            source_revs: BTreeMap::new(),
            gitea_head_sha: Some(head.to_ascii_lowercase()),
            reason: None,
        },
        Ok(head) => StampIdentityCapture::unproven(format!(
            "the fork branch {owner}/{repo}@{branch} head {head:?} is not a commit SHA to stamp"
        )),
        Err(error) => StampIdentityCapture::unproven(format!(
            "cannot read the fork branch {owner}/{repo}@{branch} head through geectl: {error}"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use geectl::error::ErrorKind;
    use geectl::obs::{ServiceState, SourceFile};

    const PLAIN: &str = "11111111111111111111111111111111";
    const EXPANDED: &str = "22222222222222222222222222222222";
    const OTHER: &str = "33333333333333333333333333333333";
    const SPEC_MD5: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const CHANGES_MD5: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const LINK_MD5: &str = "cccccccccccccccccccccccccccccccc";
    const SERVICE_MD5: &str = "dddddddddddddddddddddddddddddddd";
    const GENERATED_MD5: &str = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";

    fn entry(name: &str, md5: &str) -> SourceFile {
        SourceFile {
            name: name.to_string(),
            size: Some(1),
            mtime: Some(1),
            md5: Some(md5.to_string()),
        }
    }

    fn listing(srcmd5: &str, files: Vec<SourceFile>) -> DirectoryListing {
        DirectoryListing {
            entries: files,
            linkinfo: None,
            link_present: false,
            link_error: None,
            link_lsrcmd5: None,
            link_xsrcmd5: None,
            serviceinfo: None,
            srcmd5: Some(srcmd5.to_string()),
        }
    }

    fn plain_files() -> Vec<SourceFile> {
        vec![
            entry("foo.spec", SPEC_MD5),
            entry("foo.changes", CHANGES_MD5),
        ]
    }

    fn tree_of(files: &[SourceFile]) -> String {
        QueueEntry::gate_tree_key(
            &files
                .iter()
                .map(|file| (file.name.clone(), file.md5.clone().unwrap()))
                .collect(),
        )
    }

    /// Run the capture over scripted plain/expanded reads,
    /// recording the bracket order.
    fn run_capture(
        package: &str,
        tree: &str,
        plain: DirectoryListing,
        expanded: DirectoryListing,
    ) -> (StampIdentityCapture, Vec<bool>) {
        capture_reads(
            package,
            tree,
            vec![plain.clone(), expanded.clone(), plain, expanded],
        )
    }

    fn capture_reads(
        package: &str,
        tree: &str,
        reads: Vec<DirectoryListing>,
    ) -> (StampIdentityCapture, Vec<bool>) {
        let mut reads = reads.into_iter();
        let mut order = Vec::new();
        let capture =
            capture_obs_stamp_identity("home:user:branches:foo", package, tree, &mut |expand| {
                order.push(expand);
                Ok(reads.next().expect("the bracket reads four listings"))
            });
        (capture, order)
    }

    fn assert_unproven(capture: &StampIdentityCapture) {
        assert!(capture.source_revs.is_empty(), "{capture:?}");
        assert!(capture.gitea_head_sha.is_none(), "{capture:?}");
        assert!(capture.reason.is_some(), "{capture:?}");
        assert!(!capture.proven());
    }

    #[test]
    fn plain_package_proves_its_srcmd5_in_bracket_order() {
        let files = plain_files();
        let tree = tree_of(&files);
        let (capture, order) = run_capture(
            "foo",
            &tree,
            listing(PLAIN, files.clone()),
            listing(PLAIN, files),
        );
        assert_eq!(order, vec![false, true, false, true]);
        assert!(capture.proven(), "{capture:?}");
        assert_eq!(
            capture.source_revs,
            BTreeMap::from([("foo".to_string(), PLAIN.to_string())])
        );
        assert_eq!(
            capture.to_json(),
            format!(
                "{{\"source_revs\":{{\"foo\":\"{PLAIN}\"}},\"gitea_head_sha\":null,\"reason\":null}}"
            )
        );
    }

    #[test]
    fn dotted_package_is_the_one_source_key() {
        let files = plain_files();
        let tree = tree_of(&files);
        let (capture, _) = run_capture(
            "foo.bar",
            &tree,
            listing(PLAIN, files.clone()),
            listing(PLAIN, files),
        );
        assert_eq!(
            capture.source_revs,
            BTreeMap::from([("foo.bar".to_string(), PLAIN.to_string())])
        );
    }

    fn link_listings() -> (DirectoryListing, DirectoryListing, String) {
        let mut plain = listing(
            PLAIN,
            vec![
                entry("_link", LINK_MD5),
                entry("foo.spec", SPEC_MD5),
                entry("foo.changes", CHANGES_MD5),
            ],
        );
        plain.link_present = true;
        plain.linkinfo = Some(("devel:foo".to_string(), "foo".to_string()));
        plain.link_lsrcmd5 = Some(PLAIN.to_string());
        plain.link_xsrcmd5 = Some(EXPANDED.to_string());
        let mut expanded = listing(EXPANDED, plain_files());
        expanded.link_present = true;
        expanded.linkinfo = plain.linkinfo.clone();
        expanded.link_lsrcmd5 = Some(PLAIN.to_string());
        expanded.link_xsrcmd5 = Some(EXPANDED.to_string());
        let tree = tree_of(&plain_files());
        (plain, expanded, tree)
    }

    #[test]
    fn link_proves_the_expanded_srcmd5() {
        let (plain, expanded, tree) = link_listings();
        let (capture, _) = run_capture("foo", &tree, plain, expanded);
        assert!(capture.proven(), "{capture:?}");
        assert_eq!(capture.source_revs["foo"], EXPANDED);
    }

    #[test]
    fn unnamed_link_proves_nothing() {
        let (mut plain, expanded, tree) = link_listings();
        plain.link_xsrcmd5 = None;
        let (capture, _) = run_capture("foo", &tree, plain, expanded);
        assert_unproven(&capture);
    }

    fn service_listings() -> (DirectoryListing, DirectoryListing, String) {
        let state = ServiceState {
            code: ServiceCode::Succeeded,
            xsrcmd5: Some(EXPANDED.to_string()),
            lsrcmd5: Some(PLAIN.to_string()),
            error: None,
        };
        let mut plain = listing(
            PLAIN,
            vec![
                entry("_service", SERVICE_MD5),
                entry("foo.spec", SPEC_MD5),
                entry("foo.changes", CHANGES_MD5),
            ],
        );
        plain.serviceinfo = Some(state.clone());
        let mut expanded = listing(
            EXPANDED,
            vec![
                entry("_service", SERVICE_MD5),
                entry("_service:tar_scm:foo.tar.gz", GENERATED_MD5),
                entry("foo.spec", SPEC_MD5),
                entry("foo.changes", CHANGES_MD5),
            ],
        );
        expanded.serviceinfo = Some(state);
        // The stamped tree covers `_service` but no `_service:*`.
        let tree = tree_of(&[
            entry("_service", SERVICE_MD5),
            entry("foo.spec", SPEC_MD5),
            entry("foo.changes", CHANGES_MD5),
        ]);
        (plain, expanded, tree)
    }

    #[test]
    fn service_proves_the_expanded_srcmd5() {
        let (plain, expanded, tree) = service_listings();
        let (capture, _) = run_capture("foo", &tree, plain, expanded);
        assert!(capture.proven(), "{capture:?}");
        assert_eq!(capture.source_revs["foo"], EXPANDED);
    }

    #[test]
    fn unnamed_service_proves_nothing() {
        let (mut plain, mut expanded, tree) = service_listings();
        plain.serviceinfo = None;
        expanded.serviceinfo = None;
        let (capture, _) = run_capture("foo", &tree, plain, expanded);
        assert_unproven(&capture);
    }

    #[test]
    fn service_error_and_running_service_prove_nothing() {
        let (mut plain, expanded, tree) = service_listings();
        plain.serviceinfo.as_mut().unwrap().error = Some("boom".to_string());
        let (capture, _) = run_capture("foo", &tree, plain, expanded.clone());
        assert_unproven(&capture);

        let (mut plain, expanded, tree) = service_listings();
        plain.serviceinfo.as_mut().unwrap().code = ServiceCode::Running;
        let (capture, _) = run_capture("foo", &tree, plain, expanded);
        assert_unproven(&capture);
    }

    #[test]
    fn link_error_proves_nothing() {
        let (mut plain, expanded, tree) = link_listings();
        plain.link_error = Some("unresolvable".to_string());
        let (capture, _) = run_capture("foo", &tree, plain, expanded);
        assert_unproven(&capture);
    }

    #[test]
    fn moved_bracket_proves_nothing() {
        let files = plain_files();
        let tree = tree_of(&files);
        // The plain listing moves between the bracket reads.
        let (capture, _) = capture_reads(
            "foo",
            &tree,
            vec![
                listing(PLAIN, files.clone()),
                listing(PLAIN, files.clone()),
                listing(OTHER, files.clone()),
                listing(OTHER, files.clone()),
            ],
        );
        assert_unproven(&capture);
        // The expansion moves while the plain listing stands.
        let (plain, expanded, tree) = link_listings();
        let mut moved = expanded.clone();
        moved.srcmd5 = Some(OTHER.to_string());
        moved.link_xsrcmd5 = Some(OTHER.to_string());
        let (capture, _) = capture_reads("foo", &tree, vec![plain.clone(), expanded, plain, moved]);
        assert_unproven(&capture);
    }

    #[test]
    fn expanded_files_must_hash_to_the_stamped_tree() {
        let files = plain_files();
        let tree = tree_of(&files);
        let mut expanded_files = files.clone();
        expanded_files[0].md5 = Some(OTHER.to_string());
        let (capture, _) = run_capture(
            "foo",
            &tree,
            listing(PLAIN, files),
            listing(PLAIN, expanded_files),
        );
        assert_unproven(&capture);
        assert!(
            capture.reason.as_deref().unwrap().contains("does not hold"),
            "{capture:?}"
        );
    }

    #[test]
    fn malformed_listings_prove_nothing() {
        let files = plain_files();
        let tree = tree_of(&files);
        // No srcmd5 digest.
        let mut plain = listing(PLAIN, files.clone());
        plain.srcmd5 = None;
        let (capture, _) = run_capture("foo", &tree, plain, listing(PLAIN, files.clone()));
        assert_unproven(&capture);
        // A duplicated entry.
        let mut dup = files.clone();
        dup.push(entry("foo.spec", SPEC_MD5));
        let (capture, _) = run_capture(
            "foo",
            &tree,
            listing(PLAIN, dup),
            listing(PLAIN, files.clone()),
        );
        assert_unproven(&capture);
        // An entry with no md5.
        let mut no_md5 = files.clone();
        no_md5[0].md5 = None;
        let (capture, _) = run_capture(
            "foo",
            &tree,
            listing(PLAIN, no_md5),
            listing(PLAIN, files.clone()),
        );
        assert_unproven(&capture);
        // An identity leg that is not a digest.
        let (mut plain, expanded, tree) = link_listings();
        plain.link_xsrcmd5 = Some("not-a-digest".to_string());
        let (capture, _) = run_capture("foo", &tree, plain, expanded);
        assert_unproven(&capture);
    }

    #[test]
    fn link_and_service_naming_distinct_stages_prove_nothing() {
        let (mut plain, mut expanded, tree) = service_listings();
        // The link stage names a different expansion than the
        // service stage's final identity.
        for listing in [&mut plain, &mut expanded] {
            listing.link_present = true;
            listing.link_lsrcmd5 = Some(PLAIN.to_string());
            listing.link_xsrcmd5 = Some(OTHER.to_string());
        }
        let (capture, _) = run_capture("foo", &tree, plain, expanded);
        assert_unproven(&capture);
    }

    #[test]
    fn binding_mismatch_and_unbound_expansion_prove_nothing() {
        let (mut plain, expanded, tree) = link_listings();
        plain.link_lsrcmd5 = Some(OTHER.to_string());
        let (capture, _) = run_capture("foo", &tree, plain, expanded.clone());
        assert_unproven(&capture);

        let (plain, mut expanded, tree) = link_listings();
        expanded.link_lsrcmd5 = None;
        let (capture, _) = run_capture("foo", &tree, plain, expanded);
        assert_unproven(&capture);
    }

    #[test]
    fn first_failed_read_stops_the_capture() {
        let files = plain_files();
        let tree = tree_of(&files);
        let mut order = Vec::new();
        let capture =
            capture_obs_stamp_identity("home:user:branches:foo", "foo", &tree, &mut |expand| {
                order.push(expand);
                if expand {
                    Err(GeectlError::new(ErrorKind::ServerError, "boom"))
                } else {
                    Ok(listing(PLAIN, files.clone()))
                }
            });
        assert_eq!(order, vec![false, true], "no retry past the failed read");
        assert_unproven(&capture);
    }

    #[test]
    fn malformed_tree_reads_nothing() {
        // An uppercase tree is not a gate tree key either:
        // collect refuses it, so capture reads nothing for it.
        let mut reads = 0;
        let capture = capture_obs_stamp_identity(
            "home:user:branches:foo",
            "foo",
            &"A".repeat(64),
            &mut |_| {
                reads += 1;
                Ok(listing(PLAIN, plain_files()))
            },
        );
        assert_eq!(reads, 0);
        assert_unproven(&capture);
    }

    #[test]
    fn gitea_head_proves_the_identity() {
        let head = "0123456789abcdef0123456789abcdef01234567";
        let capture =
            capture_gitea_stamp_identity("user", "foo", "fix", &mut || Ok(head.to_string()));
        assert!(capture.proven(), "{capture:?}");
        assert!(capture.source_revs.is_empty());
        assert_eq!(capture.gitea_head_sha.as_deref(), Some(head));
    }

    #[test]
    fn gitea_malformed_or_failed_head_proves_nothing() {
        let capture =
            capture_gitea_stamp_identity("user", "foo", "fix", &mut || Ok("main".to_string()));
        assert_unproven(&capture);
        let capture = capture_gitea_stamp_identity("user", "foo", "fix", &mut || {
            Err(GeectlError::new(ErrorKind::NotFound, "no branch"))
        });
        assert_unproven(&capture);
    }

    #[test]
    fn listing_floats_on_each_signal_alone() {
        // Each floating signal marks the listing on its own
        // (the service legs necessarily carry their
        // serviceinfo): the
        // bracket judges a floating expansion only when the
        // plain listing names the expanded identity, so no
        // single signal may read as a fixed revision.
        let base = listing(PLAIN, plain_files());
        assert!(!listing_identity(&base).unwrap().floats);

        let mut variants: Vec<DirectoryListing> = Vec::new();
        let mut by_link_present = base.clone();
        by_link_present.link_present = true;
        variants.push(by_link_present);
        let mut by_linkinfo = base.clone();
        by_linkinfo.linkinfo = Some(("devel:foo".to_string(), "foo".to_string()));
        variants.push(by_linkinfo);
        let service = |lsrcmd5: Option<&str>, xsrcmd5: Option<&str>| ServiceState {
            code: ServiceCode::Succeeded,
            xsrcmd5: xsrcmd5.map(str::to_string),
            lsrcmd5: lsrcmd5.map(str::to_string),
            error: None,
        };
        let mut by_serviceinfo = base.clone();
        by_serviceinfo.serviceinfo = Some(service(None, None));
        variants.push(by_serviceinfo);
        for name in ["_link", "_service", "_service:tar_scm:foo.tar.gz"] {
            let mut files = plain_files();
            files.push(entry(name, LINK_MD5));
            variants.push(listing(PLAIN, files));
        }
        let mut by_link_lsrcmd5 = base.clone();
        by_link_lsrcmd5.link_lsrcmd5 = Some(PLAIN.to_string());
        variants.push(by_link_lsrcmd5);
        let mut by_link_xsrcmd5 = base.clone();
        by_link_xsrcmd5.link_xsrcmd5 = Some(EXPANDED.to_string());
        variants.push(by_link_xsrcmd5);
        let mut by_service_lsrcmd5 = base.clone();
        by_service_lsrcmd5.serviceinfo = Some(service(Some(PLAIN), None));
        variants.push(by_service_lsrcmd5);
        let mut by_service_xsrcmd5 = base.clone();
        by_service_xsrcmd5.serviceinfo = Some(service(None, Some(EXPANDED)));
        variants.push(by_service_xsrcmd5);

        for variant in &variants {
            let identity =
                listing_identity(variant).unwrap_or_else(|| panic!("{variant:?} must normalize"));
            assert!(identity.floats, "{variant:?} must float");
        }
    }

    #[test]
    fn listing_refuses_bad_legs_and_entry_names() {
        // An identity leg that is not a digest, and an empty or
        // path-like entry name, prove no identity.
        let mut bad_leg = listing(PLAIN, plain_files());
        bad_leg.link_xsrcmd5 = Some("not-a-digest".to_string());
        assert!(listing_identity(&bad_leg).is_none());
        let mut bad_service_leg = listing(PLAIN, plain_files());
        bad_service_leg.serviceinfo = Some(ServiceState {
            code: ServiceCode::Succeeded,
            xsrcmd5: Some("not-a-digest".to_string()),
            lsrcmd5: None,
            error: None,
        });
        assert!(listing_identity(&bad_service_leg).is_none());
        for name in ["", "sub/foo.spec"] {
            let mut files = plain_files();
            files.push(entry(name, SPEC_MD5));
            assert!(
                listing_identity(&listing(PLAIN, files)).is_none(),
                "{name:?}"
            );
        }
    }

    #[test]
    fn one_sided_float_without_a_named_identity_proves_nothing() {
        // Floating on either side of the bracket alone still
        // requires the plain listing to name the expanded
        // identity.
        let files = plain_files();
        let tree = tree_of(&files);
        let mut expanded = listing(PLAIN, files.clone());
        expanded.link_present = true;
        let (capture, _) = run_capture("foo", &tree, listing(PLAIN, files.clone()), expanded);
        assert_unproven(&capture);
        let mut plain = listing(PLAIN, files.clone());
        plain.link_present = true;
        let (capture, _) = run_capture("foo", &tree, plain, listing(PLAIN, files));
        assert_unproven(&capture);
    }
}
