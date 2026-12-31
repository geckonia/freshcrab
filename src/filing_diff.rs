//! Display-only evidence. Neither gate evaluation nor filing reads the cache.
use crate::gates::is_text_file;
use crate::obs_gateway::{ObsGateway, PublicDisplayFile};
use crate::queue::QueueEntry;
use crate::worker::UpdatePlan;
use geectl::changelog::PackageSnapshot;
use geectl::obs::{DirectoryListing, OBS_API_BASE};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;
use std::path::PathBuf;
use std::sync::Arc;

const INPUT: usize = PublicDisplayFile::MAX_BYTES;
const LINES: usize = 2000;
const PATCH: usize = 64 * 1024;
const CACHE: usize = 1024 * 1024;
const WITHHELD: &str = "Public source evidence unavailable or unclassified";
const DRIFT: &str = "Source bytes do not match the validated revision";
type Result<T> = std::result::Result<T, &'static str>;

pub(crate) fn pin(
    gateway: &dyn ObsGateway,
    plan: &UpdatePlan,
    target: Option<(&str, &str)>,
    package: &str,
) -> Result<DirectoryListing> {
    let instance = gateway
        .resolve_instance(&plan.instance)
        .map_err(|_| WITHHELD)?;
    if instance.url.trim_end_matches('/') != OBS_API_BASE
        || instance.alias.is_empty()
        || !(instance.alias == plan.instance
            || (instance.is_default && matches!(plan.instance.as_str(), "" | "default")))
    {
        return Err(WITHHELD);
    }
    let (project, name) = target.ok_or("No changelog target")?;
    if plan.devel_project.as_deref() != Some(project) || name != package {
        return Err("Validated target differs from the devel package");
    }
    gateway
        .display_listing(project, package)
        .ok_or("Missing devel snapshot")
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Record {
    pub version: u8,
    pub instance: String,
    pub package: String,
    pub upstream: String,
    pub factory: String,
    pub devel: String,
    pub branch: String,
    pub source_package: String,
    pub tree: String,
    #[serde(flatten)]
    pub evidence: Evidence,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum Evidence {
    Available {
        baseline: String,
        revision: String,
        patch: String,
        truncated: bool,
    },
    Unavailable {
        reason: String,
    },
}

impl Record {
    pub(crate) fn matches(&self, entry: &QueueEntry) -> bool {
        let (Some(filing), Some(stamp)) = (&entry.pending_filing, &entry.gate_stamp) else {
            return false;
        };
        self.version == 1
            && !entry.target.is_leap()
            && self.instance == entry.instance
            && self.package == entry.package
            && self.factory == entry.factory_version
            && self.upstream == entry.upstream_version
            && filing.kind == "submit"
            && filing.target_project == self.devel
            && filing.source_project == self.branch
            && filing.source_packages.as_slice() == [self.source_package.as_str()]
            && filing.tree == self.tree
            && stamp.tree == self.tree
            && QueueEntry::gate_tree_key(&stamp.files) == self.tree
    }

    pub(crate) fn id(&self) -> String {
        let digest = Sha256::digest(serde_json::to_vec(self).expect("serializable comparison"));
        digest.iter().map(|b| format!("{b:02x}")).collect()
    }
}

pub(crate) fn capture(
    gateway: &dyn ObsGateway,
    entry: &QueueEntry,
    plan: &UpdatePlan,
    baseline: Result<DirectoryListing>,
    old: Option<&PackageSnapshot>,
    new: Option<&PackageSnapshot>,
) -> Option<Record> {
    let stamp = entry.gate_stamp.as_ref()?;
    let branch = plan.branch_project.as_ref()?;
    let package = plan.devel_package.as_ref().unwrap_or(&plan.package);
    let devel = plan.devel_project.as_ref()?;
    let compare = || {
        let base = baseline?;
        let head = gateway
            .display_listing(branch, package)
            .ok_or("Missing branch snapshot")?;
        let read = |file: &PublicDisplayFile| gateway.public_display_bytes(file).ok_or(WITHHELD);
        let mut budget = Budget::default();
        let before = budget.snapshot(&read, devel, package, base, old)?;
        let after = budget.snapshot(&read, branch, package, head, new)?;
        if after.files != stamp.files {
            return Err(DRIFT);
        }
        Ok(diff(before, after))
    };
    Some(Record {
        version: 1,
        instance: entry.instance.clone(),
        package: entry.package.clone(),
        upstream: plan.upstream_version.clone(),
        factory: plan.factory_version.clone(),
        devel: devel.clone(),
        branch: branch.clone(),
        source_package: package.clone(),
        tree: stamp.tree.clone(),
        evidence: compare().unwrap_or_else(|reason| Evidence::Unavailable {
            reason: reason.into(),
        }),
    })
}

struct Snapshot {
    revision: String,
    files: BTreeMap<String, String>,
    text: BTreeMap<String, String>,
}

#[derive(Default)]
struct Budget {
    bytes: usize,
    reads: usize,
}

impl Budget {
    fn snapshot(
        &mut self,
        read: &dyn Fn(&PublicDisplayFile) -> Result<Vec<u8>>,
        project: &str,
        package: &str,
        listing: DirectoryListing,
        validated: Option<&PackageSnapshot>,
    ) -> Result<Snapshot> {
        let revision = listing
            .srcmd5
            .filter(|s| crate::obs_gateway::is_srcmd5_digest(s))
            .ok_or("Missing pinned source revision")?;
        if listing.link_error.is_some() {
            return Err("Unresolved source link");
        }
        let mut files = BTreeMap::new();
        let mut text = BTreeMap::new();
        let mut lines = 0;
        for file in listing.entries {
            let name = file.name;
            let relevant = is_text_file(&name);
            if name.starts_with("_service:") && relevant {
                return Err("Generated spec or changelog excluded from the gated tree");
            }
            if name == "_link" || name.starts_with("_service:") {
                continue;
            }
            let hash = file.md5.unwrap_or_else(|| "-".into());
            if files.insert(name.clone(), hash.clone()).is_some() {
                return Err(DRIFT);
            }
            if !relevant {
                continue;
            }
            if name.len() > 255 || name.contains('/') || name.chars().any(char::is_control) {
                return Err("Unsupported source path");
            }
            let size = file.size.ok_or("Missing source size")?;
            if size > (INPUT - self.bytes) as u64 || self.reads >= 32 {
                return Err("Comparison exceeds 256 KiB or 32 source reads");
            }
            self.reads += 1;
            self.bytes += size as usize;
            // An authenticated listing alone is not evidence that a file is public.
            let file =
                PublicDisplayFile::new(project, package, &name, &revision, (size as usize).max(1))
                    .ok_or(WITHHELD)?;
            let bytes = read(&file)?;
            if bytes.len() as u64 != size || format!("{:x}", md5::compute(&bytes)) != hash {
                return Err(DRIFT);
            }
            let body = String::from_utf8(bytes).map_err(|_| "Source is not UTF-8")?;
            if body.contains('\0') {
                return Err("Binary source");
            }
            lines += body.split_inclusive('\n').count();
            if lines > LINES {
                return Err("Source exceeds 2,000 lines per side");
            }
            text.insert(name, body);
        }
        let checked = validated.ok_or("Missing validation snapshot")?;
        // Every displayed spec/changes byte binds to the
        // validated snapshot under its exact name, case-variant
        // spellings included — not only the stem pair.
        for (path, body) in &text {
            if checked.files.get(path) != Some(body) {
                return Err(DRIFT);
            }
        }
        Ok(Snapshot {
            revision,
            files,
            text,
        })
    }
}

fn diff(before: Snapshot, after: Snapshot) -> Evidence {
    let mut patch = String::new();
    let mut truncated = false;
    for path in before
        .text
        .keys()
        .chain(after.text.keys())
        .collect::<BTreeSet<_>>()
    {
        let old = before.text.get(path);
        let new = after.text.get(path);
        if old == new {
            continue;
        }
        let a = old.map_or_else(|| "/dev/null".into(), |_| format!("a/{path}"));
        let b = new.map_or_else(|| "/dev/null".into(), |_| format!("b/{path}"));
        let mut file = format!("--- {a}\n+++ {b}\n");
        hunks(
            &mut file,
            old.map_or("", String::as_str),
            new.map_or("", String::as_str),
        );
        if patch.len() + file.len() > PATCH {
            truncated = true;
            let mut end = PATCH - patch.len();
            while !file.is_char_boundary(end) {
                end -= 1;
            }
            patch.push_str(&file[..end]);
            break;
        }
        patch.push_str(&file);
    }
    Evidence::Available {
        baseline: before.revision,
        revision: after.revision,
        patch,
        truncated,
    }
}

// Zero-context unified hunks. The aggregate line limits bound LCS to 4M cells.
fn hunks(out: &mut String, old: &str, new: &str) {
    let a: Vec<_> = old.split_inclusive('\n').collect();
    let b: Vec<_> = new.split_inclusive('\n').collect();
    let width = b.len() + 1;
    let mut lengths = vec![0u16; (a.len() + 1) * width];
    for i in (0..a.len()).rev() {
        for j in (0..b.len()).rev() {
            let k = i * width + j;
            lengths[k] = if a[i] == b[j] {
                lengths[k + width + 1] + 1
            } else {
                lengths[k + width].max(lengths[k + 1])
            };
        }
    }
    let (mut i, mut j) = (0, 0);
    while i < a.len() || j < b.len() {
        if a.get(i) == b.get(j) {
            i += 1;
            j += 1;
            continue;
        }
        let (start, dest) = (i, j);
        while a.get(i) != b.get(j) {
            let k = i * width + j;
            if j == b.len() || (i < a.len() && lengths[k + width] >= lengths[k + 1]) {
                i += 1;
            } else {
                j += 1;
            }
        }
        writeln!(
            out,
            "@@ -{},{} +{},{} @@",
            start + usize::from(i > start),
            i - start,
            dest + usize::from(j > dest),
            j - dest
        )
        .unwrap();
        for (prefix, lines) in [('-', &a[start..i]), ('+', &b[dest..j])] {
            for line in lines {
                out.push(prefix);
                out.push_str(line);
                if !line.ends_with('\n') {
                    out.push_str("\n\\ No newline at end of file\n");
                }
            }
        }
    }
}

fn cache_path(queue: &str) -> PathBuf {
    PathBuf::from(format!("{queue}.comparisons"))
}

fn pending_path(queue: &str) -> PathBuf {
    format!("{queue}.comparisons.pending").into()
}

// Only the queue rename commits a generation. Repeated failed publications
// replace the proposal, never the recovery copy for the published queue.
#[derive(Serialize, Deserialize)]
struct Pending {
    proposed_sha256: [u8; 32],
    committed: Vec<Record>,
    proposed: Vec<Record>,
}

fn pending_records(
    queue: &str,
    current: Option<&[u8]>,
) -> std::result::Result<Option<Vec<Record>>, String> {
    let Some((bytes, _)) =
        crate::atomic::read_guarded_bytes(&pending_path(queue), Some((2 * CACHE + 256) as u64))?
    else {
        return Ok(None);
    };
    let records = if let Ok(pending) = serde_json::from_slice::<Pending>(&bytes) {
        if current.is_some_and(|text| Sha256::digest(text)[..] == pending.proposed_sha256) {
            pending.proposed
        } else {
            pending.committed
        }
    } else {
        // Single-generation pending files predate the queue digest.
        serde_json::from_slice::<Vec<Record>>(&bytes).unwrap_or_default()
    };
    if records.len() > 16 || serde_json::to_vec(&records).unwrap().len() > CACHE {
        return Ok(Some(Vec::new()));
    }
    Ok(Some(records))
}

// A pending rename or an orphan needs a write even after the original writer exits.
pub(crate) fn restore(queue: &str, text: &str, entries: &mut [QueueEntry]) -> bool {
    let pending = pending_records(queue, Some(text.as_bytes()));
    let dirty = !matches!(pending, Ok(None));
    reconcile(queue, entries, pending.ok().flatten()).unwrap_or(true) || dirty
}

fn reconcile(
    queue: &str,
    entries: &mut [QueueEntry],
    pending: Option<Vec<Record>>,
) -> std::result::Result<bool, String> {
    // Reserve room for new captures before filling gaps from the sidecar.
    let mut budget = CacheBudget::default();
    for entry in entries.iter_mut() {
        if let Some(record) = entry.comparison.as_deref()
            && (entry.comparison_id.as_ref() != Some(&record.id()) || !budget.admit(record))
        {
            entry.comparison = None;
        }
    }
    let mut dirty = false;
    let mut merge = |records: Vec<Record>| {
        for record in records.into_iter().take(16) {
            let id = record.id();
            if let Some(entry) = entries
                .iter_mut()
                .find(|e| e.comparison_id.as_ref() == Some(&id) && record.matches(e))
            {
                if entry.comparison.is_none() && budget.admit(&record) {
                    entry.comparison = Some(Arc::new(record));
                }
            } else {
                dirty = true;
            }
        }
    };
    if let Some(records) = pending {
        merge(records);
    }
    if let Some((bytes, _)) =
        crate::atomic::read_guarded_bytes(&cache_path(queue), Some(CACHE as u64))?
    {
        let Ok(records) = serde_json::from_slice(&bytes) else {
            return Ok(true);
        };
        merge(records);
    }
    Ok(dirty)
}

#[derive(Default)]
struct CacheBudget {
    count: usize,
    bytes: usize,
}

impl CacheBudget {
    fn admit(&mut self, record: &Record) -> bool {
        let bytes = serde_json::to_vec(record).unwrap().len() + usize::from(self.count != 0);
        if self.count == 16 || self.bytes + bytes + 2 > CACHE {
            return false;
        }
        self.bytes += bytes;
        self.count += 1;
        true
    }
}

pub(crate) fn publish(entries: &mut [QueueEntry], record: Record) {
    let mut budget = CacheBudget::default();
    if !budget.admit(&record) {
        return;
    }
    for entry in entries.iter_mut() {
        if let Some(previous) = entry.comparison.as_deref()
            && (!previous.matches(entry) || !budget.admit(previous))
        {
            entry.comparison = None;
        }
    }
    if let Some(entry) = entries.iter_mut().find(|e| record.matches(e)) {
        entry.comparison_id = Some(record.id());
        entry.comparison = Some(Arc::new(record));
    }
}

// Persist only the comparisons that survived the queue merge, including when
// a filing disappeared without a replacement. A lost cache is not a gate error.
pub(crate) fn cache_update<'a>(
    entries: &mut [QueueEntry],
    loaded: impl Iterator<Item = &'a QueueEntry>,
    retry: bool,
) -> bool {
    fn key(entry: &QueueEntry) -> Option<(&str, bool)> {
        Some((entry.comparison_id.as_deref()?, entry.comparison.is_some()))
    }
    let old: BTreeSet<_> = loaded.filter_map(key).collect();
    for entry in entries.iter_mut() {
        if entry.pending_filing.is_none()
            || entry.comparison.as_ref().is_some_and(|r| !r.matches(entry))
        {
            entry.comparison = None;
            entry.comparison_id = None;
        }
    }
    let current: BTreeSet<_> = entries.iter().filter_map(key).collect();
    retry || current != old
}

fn encode(entries: &[QueueEntry]) -> String {
    let records: Vec<_> = entries
        .iter()
        .filter_map(|e| e.comparison.as_deref())
        .collect();
    serde_json::to_string(&records).unwrap()
}

// After CAS, before publishing new IDs. Display failures never block a filing.
pub(crate) fn stage(queue: &str, current: Option<&[u8]>, text: &str, entries: &mut [QueueEntry]) {
    let Ok(committed) = pending_records(queue, current) else {
        return;
    };
    let _ = reconcile(queue, entries, committed.clone());
    let pending = Pending {
        proposed_sha256: Sha256::digest(text.as_bytes()).into(),
        committed: committed.unwrap_or_default(),
        proposed: entries
            .iter()
            .filter_map(|e| e.comparison.as_deref().cloned())
            .collect(),
    };
    let _ = crate::atomic::atomic_write_private(
        &pending_path(queue),
        &serde_json::to_string(&pending).unwrap(),
    );
}

// Under the queue guard, recover matching repairs invisible to the queue CAS.
pub(crate) fn store(queue: &str, text: &str, entries: &mut [QueueEntry]) -> bool {
    let Ok(pending) = pending_records(queue, Some(text.as_bytes())) else {
        return false;
    };
    if reconcile(queue, entries, pending).is_err()
        || crate::atomic::atomic_write_private(&cache_path(queue), &encode(entries)).is_err()
    {
        return false;
    }
    match std::fs::remove_file(pending_path(queue)) {
        Ok(()) => true,
        Err(e) => e.kind() == std::io::ErrorKind::NotFound,
    }
}

// The guarded queue writer releases its lock on return. A newer writer may
// already own the sidecar by the time we reacquire it.
pub(crate) fn store_if_current(queue: &str, expected: &str, entries: &mut [QueueEntry]) -> bool {
    let path = std::path::Path::new(queue);
    let Ok(_guard) = crate::atomic::guard_lock(path) else {
        return false;
    };
    matches!(crate::atomic::read_guarded_bytes(path, Some(expected.len() as u64)),
        Ok(Some((disk, _))) if disk == expected.as_bytes())
        && store(queue, expected, entries)
}

pub enum View<'a> {
    Current(&'a Record),
    Missing { reason: &'static str },
}

pub(crate) fn view(entry: &QueueEntry) -> View<'_> {
    let reason = match (&entry.comparison_id, &entry.comparison) {
        (Some(id), Some(r)) if r.matches(entry) && r.id() == *id => return View::Current(r),
        (_, Some(_)) => "Comparison no longer matches this filing",
        (Some(_), None) => "Comparison missing or evicted",
        _ => "No pinned Factory comparison recorded",
    };
    View::Missing { reason }
}

impl View<'_> {
    pub fn html(&self, escape: fn(&str) -> String) -> String {
        let mut out = String::from(
            "<section aria-labelledby=\"filing-diff\"><h2 id=\"filing-diff\">Spec and changelog</h2>",
        );
        let reason = match self {
            View::Missing { reason, .. } => Some(*reason),
            View::Current(record) => match &record.evidence {
                Evidence::Unavailable { reason } => Some(reason.as_str()),
                Evidence::Available {
                    baseline,
                    revision,
                    patch,
                    truncated,
                } => {
                    write!(out, "<section class=\"overflow-auto\" tabindex=\"0\" aria-label=\"Compared revisions\"><pre translate=\"no\">Devel {}/{} @ {}\nBranch {} @ {}\nGated tree {}</pre></section>",
                        escape(&record.devel), escape(&record.source_package), escape(baseline),
                        escape(&record.branch), escape(revision), escape(&record.tree)).unwrap();
                    if *truncated {
                        out.push_str("<p>Partial patch: truncated at 64 KiB.</p>");
                    }
                    if patch.is_empty() && !*truncated {
                        out.push_str("<p>No spec or changelog edits.</p>");
                    } else {
                        out.push_str("<section class=\"overflow-auto\" tabindex=\"0\" aria-label=\"Unified diff\"><pre translate=\"no\">");
                        out.push_str(&escape(patch));
                        out.push_str("</pre></section>");
                    }
                    None
                }
            },
        };
        if let Some(reason) = reason {
            write!(out, "<p>Unavailable: {}.</p>", escape(reason)).unwrap();
        }
        out.push_str("</section>\n");
        out
    }
}

#[cfg(test)]
pub(crate) fn fixture(entry: &QueueEntry, patch: String) -> Record {
    let filing = entry.pending_filing.as_ref().unwrap();
    Record {
        version: 1,
        instance: entry.instance.clone(),
        package: entry.package.clone(),
        upstream: entry.upstream_version.clone(),
        factory: entry.factory_version.clone(),
        devel: filing.target_project.clone(),
        branch: filing.source_project.clone(),
        source_package: filing.source_packages[0].clone(),
        tree: filing.tree.clone(),
        evidence: Evidence::Available {
            baseline: "a".repeat(32),
            revision: "b".repeat(32),
            patch,
            truncated: false,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use geectl::obs::SourceFile;

    fn snapshot(files: &[(&str, &str)]) -> Snapshot {
        Snapshot {
            revision: "a".repeat(32),
            files: BTreeMap::new(),
            text: files
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
        }
    }

    #[test]
    fn unified_ranges_rename_add_delete_and_missing_newline() {
        let old = snapshot(&[
            ("a.spec", "old\n"),
            ("b.changes", "1\n2\n3\n4\n"),
            ("same.spec", "x"),
        ]);
        let new = snapshot(&[
            ("z.spec", "old\n"),
            ("b.changes", "1\nB\n3\n4\n5"),
            ("same.spec", "x"),
        ]);
        let Evidence::Available {
            patch, truncated, ..
        } = diff(old, new)
        else {
            panic!()
        };
        assert!(!truncated);
        assert_eq!(
            patch,
            "--- a/a.spec\n+++ /dev/null\n@@ -1,1 +0,0 @@\n-old\n\
            --- a/b.changes\n+++ b/b.changes\n@@ -2,1 +2,1 @@\n-2\n+B\n@@ -4,0 +5,1 @@\n+5\n\\ No newline at end of file\n\
            --- /dev/null\n+++ b/z.spec\n@@ -0,0 +1,1 @@\n+old\n"
        );
        let same = || snapshot(&[("same.spec", "x")]);
        assert!(
            matches!(diff(same(), same()), Evidence::Available { patch, truncated:false, .. } if patch.is_empty())
        );
        let large = snapshot(&[("x.spec", &"€".repeat(PATCH))]);
        assert!(
            matches!(diff(snapshot(&[]), large), Evidence::Available { patch, truncated:true, .. } if patch.len() <= PATCH)
        );
    }

    fn listing(body: &[u8]) -> DirectoryListing {
        DirectoryListing {
            srcmd5: Some("a".repeat(32)),
            linkinfo: None,
            link_error: None,
            link_present: false,
            link_lsrcmd5: None,
            link_xsrcmd5: None,
            serviceinfo: None,
            entries: vec![SourceFile {
                name: "foo.changes".into(),
                md5: Some(format!("{:x}", md5::compute(body))),
                size: Some(body.len() as u64),
                mtime: None,
            }],
        }
    }

    #[test]
    fn case_variant_spec_binds_to_validated_and_generated_is_excluded() {
        // The shared case-insensitive predicate: a committed
        // `Bar.SPEC` is display text bound to the validated
        // snapshot under its exact name; a service-generated
        // `Bar.SPEC` is excluded from the gated tree like any
        // generated spec.
        let body = b"Name: bar\n";
        let entry = |name: &str| SourceFile {
            name: name.into(),
            md5: Some(format!("{:x}", md5::compute(body))),
            size: Some(body.len() as u64),
            mtime: None,
        };
        let listing = |name: &str| DirectoryListing {
            srcmd5: Some("a".repeat(32)),
            linkinfo: None,
            link_error: None,
            link_present: false,
            link_lsrcmd5: None,
            link_xsrcmd5: None,
            serviceinfo: None,
            entries: vec![entry(name)],
        };
        let validated = PackageSnapshot {
            files: BTreeMap::from([("Bar.SPEC".into(), "Name: bar\n".into())]),
            ..Default::default()
        };
        let read = |_file: &PublicDisplayFile| Ok(body.to_vec());
        let mut budget = Budget::default();
        let snap = budget
            .snapshot(&read, "devel", "foo", listing("Bar.SPEC"), Some(&validated))
            .unwrap();
        assert_eq!(snap.text, validated.files);
        assert_eq!(
            budget
                .snapshot(
                    &read,
                    "devel",
                    "foo",
                    listing("_service:obs_scm:Bar.SPEC"),
                    Some(&validated),
                )
                .err(),
            Some("Generated spec or changelog excluded from the gated tree")
        );
        // Displayed bytes the validated snapshot does not carry
        // under that exact name are drift, never evidence.
        let unvalidated = PackageSnapshot {
            files: BTreeMap::new(),
            ..Default::default()
        };
        assert_eq!(
            budget
                .snapshot(
                    &read,
                    "devel",
                    "foo",
                    listing("Bar.SPEC"),
                    Some(&unvalidated)
                )
                .err(),
            Some(DRIFT)
        );
    }

    #[test]
    fn guarded_cache_rejects_a_moved_queue_even_at_the_same_length() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue");
        let queue = path.to_str().unwrap();
        std::fs::write(&path, "new").unwrap();
        std::fs::write(cache_path(queue), "current").unwrap();
        assert!(!store_if_current(queue, "old", &mut []));
        assert_eq!(
            std::fs::read_to_string(cache_path(queue)).unwrap(),
            "current"
        );
        assert!(store_if_current(queue, "new", &mut []));
        assert_eq!(std::fs::read_to_string(cache_path(queue)).unwrap(), "[]");
    }

    #[test]
    fn pinned_public_bytes_must_match_validation_and_fit_before_diffing() {
        let validated = PackageSnapshot {
            files: BTreeMap::from([("foo.changes".into(), "ok".into())]),
            ..Default::default()
        };
        let calls = std::cell::Cell::new(0);
        let read = |file: &PublicDisplayFile| {
            calls.set(calls.get() + 1);
            assert_eq!(
                file.url(),
                format!(
                    "{OBS_API_BASE}/public/source/devel/foo/foo.changes?rev={}",
                    "a".repeat(32)
                )
            );
            assert_eq!(file.limit(), 2);
            Ok(b"ok".to_vec())
        };
        let mut budget = Budget::default();
        let mut missing = listing(b"ok");
        missing.srcmd5 = None;
        assert!(
            budget
                .snapshot(&read, "devel", "foo", missing, Some(&validated))
                .is_err()
        );
        assert!(
            budget
                .snapshot(
                    &read,
                    "devel",
                    "foo",
                    listing(&vec![0; INPUT + 1]),
                    Some(&validated)
                )
                .is_err()
        );
        assert_eq!(calls.get(), 0);
        let snap = budget
            .snapshot(&read, "devel", "foo", listing(b"ok"), Some(&validated))
            .unwrap();
        assert_eq!(snap.text, validated.files);
        assert_eq!(calls.get(), 1);
        assert!(matches!(
            budget.snapshot(&read, "devel", "foo", listing(b"no"), Some(&validated)),
            Err(DRIFT)
        ));
        assert!(matches!(
            budget.snapshot(
                &|_| Err(WITHHELD),
                "devel",
                "foo",
                listing(b"ok"),
                Some(&validated)
            ),
            Err(WITHHELD)
        ));
        for (body, reason) in [
            (vec![255], "Source is not UTF-8"),
            (
                vec![b'\n'; LINES + 1],
                "Source exceeds 2,000 lines per side",
            ),
            (b"moved".to_vec(), DRIFT),
        ] {
            assert_eq!(
                budget
                    .snapshot(
                        &|_| Ok(body.clone()),
                        "devel",
                        "foo",
                        listing(&body),
                        Some(&validated)
                    )
                    .err(),
                Some(reason)
            );
        }
    }
}
