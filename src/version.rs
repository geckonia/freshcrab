//! RPM version comparison.
//!
//! The `rpmvercmp` core is the `sandogasa-rpmvercmp` crate: versions are
//! compared segment by segment, where a segment is a run of digits or a run
//! of letters. Numeric segments compare numerically (so 1.10 > 1.9); alpha
//! segments compare lexically. `~` sorts before everything, including the
//! end of the string (pre-release: 1.0~rc1 < 1.0). `^` sorts after the end
//! of the string but before any other character (post-release snapshot:
//! 1.0 < 1.0^git1 < 1.0.1). Separators (anything that is not alphanumeric,
//! `~`, or `^`) are skipped.
//!
//! `rpmvercmp(a, b)` returns `Ordering::Less` if a < b, `Equal` if a == b,
//! `Greater` if a > b.
//!
//! `compare_evr` is freshcrab's own EVR splitting on top of that core, and
//! it deliberately does NOT follow the crate's `compare_evr`: a huge epoch
//! saturates to `u64::MAX` instead of falling through to 0, a non-numeric
//! `:` prefix stays part of the version, and a trailing `-` yields an empty
//! release that compares equal to no release. The unit tests below pin all
//! three. sandogasa-rpmvercmp 0.29.1 diverges on all three
//! (huge epoch sorts below a real epoch, `foo:1.0` reads equal to `1.0`, `1.0-` reads
//! newer than `1.0`),
//! so the local splitting stays until upstream semantics match.

use std::cmp::Ordering;

// The segment comparison core lives in the `sandogasa-rpmvercmp` crate;
// `compare_evr` below keeps freshcrab's own EVR splitting (see the module
// docs) on top of it. The re-export keeps `crate::version::rpmvercmp` the
// name every caller already uses.
pub use sandogasa_rpmvercmp::rpmvercmp;

fn parse_epoch(version: &str) -> (u64, &str) {
    // Both epoch spellings order by epoch: RPM `epoch:version`
    // and the PEP 440 `epoch!version` upstream spelling the
    // PyPI collector preserves. Comparison normalizes the
    // separator; the stored spelling stays as upstream wrote
    // it. A non-numeric prefix before either separator is not
    // an epoch and stays part of the version.
    if let Some((epoch, rest)) = version.split_once([':', '!'])
        && !epoch.is_empty()
        && epoch.chars().all(|c| c.is_ascii_digit())
    {
        // A huge epoch saturates to u64::MAX (it sorts above every
        // real epoch); falling through to 0 would sort it below everything.
        return (epoch.parse::<u64>().unwrap_or(u64::MAX), rest);
    }
    (0, version)
}

/// Compare two (epoch:)version-release strings the way RPM does.
///
/// Accepts "1.0-1", "2:1.0-1", the PEP 440 epoch spelling
/// "1!1.0" (ordered by epoch, like "1:1.0"), or a bare
/// version. The epoch defaults to 0; the release defaults
/// to "".
pub fn compare_evr(a: &str, b: &str) -> Ordering {
    let (epoch_a, rest_a) = parse_epoch(a);
    let (epoch_b, rest_b) = parse_epoch(b);
    if epoch_a != epoch_b {
        return epoch_a.cmp(&epoch_b);
    }

    // The release is split on the LAST `-`: the version is everything
    // before it, the release everything after (RPM's parseEVR rule).
    let (version_a, release_a) = match rest_a.rsplit_once('-') {
        Some((v, r)) => (v, r),
        None => (rest_a, ""),
    };
    let (version_b, release_b) = match rest_b.rsplit_once('-') {
        Some((v, r)) => (v, r),
        None => (rest_b, ""),
    };

    let rc = rpmvercmp(version_a, version_b);
    if rc != Ordering::Equal {
        return rc;
    }
    rpmvercmp(release_a, release_b)
}

/// Compare a package EVR against a dependency bound the way
/// RPM dependency overlap (`rpmverOverlap`) does. The epoch
/// always compares, an absent epoch reading as 0 on both
/// sides, before the version: `3:2.0-1` is greater than an
/// epoch-less `2.0` bound (it does not satisfy `<= 2.0`),
/// and `1:2.0-1` is greater than `3.0` (it does not satisfy
/// `< 3.0`). The release compares only when both sides name
/// it; a release omitted on either side overlaps, reading
/// equal at that component, so a provider `2.0` satisfies
/// `= 2.0-1` and a provider `2.0-1` satisfies `= 2.0`, while
/// two named releases still order. `None` when either
/// spelling is malformed: the bound then covers nothing,
/// never a guessed ordering.
pub fn compare_dependency_evr(evr: &str, bound: &str) -> Option<Ordering> {
    let evr = geectl::version::Evr::parse(evr)?;
    let bound = geectl::version::Evr::parse(bound)?;
    let ordering = evr.epoch.unwrap_or(0).cmp(&bound.epoch.unwrap_or(0));
    if ordering != Ordering::Equal {
        return Some(ordering);
    }
    let ordering = rpmvercmp(&evr.version, &bound.version);
    if ordering != Ordering::Equal {
        return Some(ordering);
    }
    match (&evr.release, &bound.release) {
        (Some(evr_release), Some(bound_release)) => Some(rpmvercmp(evr_release, bound_release)),
        _ => Some(Ordering::Equal),
    }
}

/// Whether `candidate` is a version update over
/// `previous`: epoch or version greater, release movement
/// alone is a rebuild and does not count. Fail-closed:
/// a malformed spelling on either side (`Evr::parse`)
/// proves no bump.
pub fn evr_version_bumped(previous: &str, candidate: &str) -> bool {
    let (Some(previous), Some(candidate)) = (
        geectl::version::Evr::parse(previous),
        geectl::version::Evr::parse(candidate),
    ) else {
        return false;
    };
    match candidate
        .epoch
        .unwrap_or(0)
        .cmp(&previous.epoch.unwrap_or(0))
    {
        Ordering::Greater => true,
        Ordering::Less => false,
        Ordering::Equal => rpmvercmp(&candidate.version, &previous.version) == Ordering::Greater,
    }
}

/// Compare two candidate version spellings: epoch first
/// (either separator, as in `compare_evr`), then `rpmvercmp`
/// on the remainder. Unlike `compare_evr` there is no
/// release split — a candidate is a version, not an EVR, and
/// separator spellings of one version (`1-0`, `1_0`) stay
/// equal. Raw `rpmvercmp` alone folds the epoch into the
/// segments (`1!1.0` reads as `1.1.0`, below `2.0`), so
/// every candidate ordering and agreement check uses this.
pub fn compare_versions(a: &str, b: &str) -> Ordering {
    let (epoch_a, rest_a) = parse_epoch(a);
    let (epoch_b, rest_b) = parse_epoch(b);
    epoch_a
        .cmp(&epoch_b)
        .then_with(|| rpmvercmp(rest_a, rest_b))
}

/// True when two version spellings name the same release:
/// `compare_versions` equality, plus trailing zero segments
/// (`2.0` and `2.0.0` are one release — RPM order alone puts
/// `2.0.0` after `2.0`, so an equality check on the order
/// read duplicate sources spelling it differently as a
/// disagreement). A leading `v`/`V` tag prefix is not part
/// of the version (`v2.0` is `2.0`, whichever side carries
/// it). Segments compare the way `rpmvercmp` splits them
/// (digit and letter runs, separators skipped, leading zeros
/// ignored, `~`/`^` kept as segments), with letter case
/// folded; epochs must match (an absent epoch is epoch 0,
/// and a huge epoch saturates like `parse_epoch`). An empty
/// spelling is not the zero release: `""` never equals
/// `"0"`, while `"0"` equals `"0.0"`.
pub fn versions_equal(a: &str, b: &str) -> bool {
    fn segments(version: &str) -> (u64, Vec<String>) {
        let (epoch, rest) = parse_epoch(strip_version_prefix(version));
        let rest = strip_version_prefix(rest);
        let mut segments: Vec<String> = Vec::new();
        let mut current = String::new();
        let mut current_is_digit: Option<bool> = None;
        for ch in rest.chars() {
            if ch == '~' || ch == '^' {
                if !current.is_empty() {
                    segments.push(std::mem::take(&mut current));
                }
                current_is_digit = None;
                segments.push(ch.to_string());
            } else if ch.is_ascii_alphanumeric() {
                let is_digit = ch.is_ascii_digit();
                if current_is_digit.is_some_and(|was_digit| was_digit != is_digit)
                    && !current.is_empty()
                {
                    segments.push(std::mem::take(&mut current));
                }
                current_is_digit = Some(is_digit);
                current.push(ch.to_ascii_lowercase());
            } else if !current.is_empty() {
                segments.push(std::mem::take(&mut current));
                current_is_digit = None;
            }
        }
        if !current.is_empty() {
            segments.push(current);
        }
        // Numeric segments compare without leading zeros, and
        // trailing zero segments carry no release difference.
        for segment in &mut segments {
            if segment.bytes().all(|b| b.is_ascii_digit()) {
                let trimmed = segment.trim_start_matches('0');
                *segment = if trimmed.is_empty() {
                    "0".to_string()
                } else {
                    trimmed.to_string()
                };
            }
        }
        // Trailing zeros drop, but one segment always stays:
        // popping the last zero would read the zero release
        // as the empty spelling.
        while segments.len() > 1 && segments.last().is_some_and(|segment| segment == "0") {
            segments.pop();
        }
        (epoch, segments)
    }
    segments(a) == segments(b)
}

/// Prerelease marker words, shared by the collectors'
/// shape classifier and the candidate ordering below: one
/// list, so a spelling classified prerelease there orders
/// below its stable release here.
pub(crate) const PRERELEASE_MARKERS: &[&str] = &[
    "alpha",
    "beta",
    "candidate",
    "releasecandidate",
    "preview",
    "snapshot",
    "prerelease",
    "milestone",
    "nightly",
    "earlyaccess",
    "canary",
    "unstable",
    "testing",
    "experimental",
    "next",
    "rc",
    "cr",
    "ea",
    "dev",
    "pre",
];

/// Hyphen suffix words that name a post/final release, not
/// a prerelease (`1.0-final`, `1.0-sp1`).
pub(crate) const STABLE_SUFFIXES: &[&str] = &[
    "post", "final", "stable", "release", "ga", "lts", "sp", "patch", "hotfix", "bugfix", "r",
    "rev",
];

/// Split a candidate version into its base and prerelease
/// suffix when it is prerelease-shaped: a hyphen suffix
/// carrying a non-stable word (`2.0-rc1`), or a marker
/// letter run attached or separated (`2.0rc1`,
/// `2.0.canary1`, `2.0a1`). `None` suffix for a stable
/// spelling; the base then is the whole version. Build
/// metadata after `+` carries no prerelease meaning and
/// stays in the base.
fn split_prerelease(version: &str) -> (&str, Option<&str>) {
    let judged = version.split('+').next().unwrap_or(version);
    // Attached marker scan inside one segment: a marker
    // run (or single-letter marker with a following
    // digit) after the segment's opening word/digits
    // (`patch1rc1`, `1rc1`, the head's `1.0rc1`).
    fn attached_marker(segment: &str) -> Option<usize> {
        let bytes = segment.as_bytes();
        let mut index = 0;
        while index < bytes.len() {
            if !bytes[index].is_ascii_alphabetic() {
                index += 1;
                continue;
            }
            let start = index;
            while index < bytes.len() && bytes[index].is_ascii_alphabetic() {
                index += 1;
            }
            let word = segment[start..index].to_ascii_lowercase();
            let followed_by_digit = index < bytes.len() && bytes[index].is_ascii_digit();
            if start > 0
                && (PRERELEASE_MARKERS.contains(&word.as_str())
                    || (matches!(word.as_str(), "a" | "b" | "c" | "m") && followed_by_digit))
            {
                return Some(start);
            }
        }
        None
    }
    // Hyphen segments judge left to right and the first
    // prerelease-shaped segment decides: an unknown or
    // marker word (`1.0-foo-rc1`, `1.0-lts-foo`) is
    // prerelease even when a marker follows it, while
    // stable and numeric segments (`-lts`, `-1`) continue
    // the scan. The head segment judges only attached
    // markers, so `1.0rc1-1` splits before its numeric
    // release and a leading word (`rc1` alone) is no
    // version with an empty base.
    let mut offset = 0;
    for (index, segment) in judged.split('-').enumerate() {
        if index == 0 {
            if let Some(at) = attached_marker(segment) {
                let base = judged[..at].trim_end_matches(['.', '_', '-']);
                if !base.is_empty() {
                    return (base, Some(&judged[at..]));
                }
            }
        } else {
            let word: String = segment
                .chars()
                .take_while(|c| c.is_ascii_alphabetic())
                .collect::<String>()
                .to_ascii_lowercase();
            if !word.is_empty() && !STABLE_SUFFIXES.contains(&word.as_str()) {
                return (&judged[..offset - 1], Some(&judged[offset..]));
            }
            if let Some(at) = attached_marker(segment) {
                let cut = offset + at;
                return (
                    judged[..cut].trim_end_matches(['-', '.', '_']),
                    Some(&judged[cut..]),
                );
            }
        }
        offset += segment.len() + 1;
    }
    (version, None)
}

/// Compare two candidate/current spellings prerelease-
/// aware: epoch first, then one shared total order on
/// (normalized head, stable tail, prerelease) for stable
/// and mixed pairs alike: a stable spelling above its
/// prerelease (`2.0` > `2.0-rc1` > `2.0-rc0`), trailing
/// zero head segments folded (`1.0.0` == `1.0`), and a
/// release suffix still orders (`1.0-2` > `1.0-1`).
fn compare_candidate(a: &str, b: &str) -> Ordering {
    let (epoch_a, rest_a) = parse_epoch(a);
    let (epoch_b, rest_b) = parse_epoch(b);
    if epoch_a != epoch_b {
        return epoch_a.cmp(&epoch_b);
    }
    let (base_a, pre_a) = split_prerelease(rest_a);
    let (base_b, pre_b) = split_prerelease(rest_b);
    // Trailing zero segments before a stable suffix are
    // the same base too (`2.0.0-lts` == `2.0-lts`).
    fn strip_release_tail(base: &str) -> (&str, Option<&str>) {
        // Strip a trailing run of release segments
        // (`-lts-stable`, `-lts1`, `-1`, `-2-1`), returning
        // the whole run as the tail. A digit-start segment
        // is a release component, separate from the
        // version: `1.0-1` keeps its `1` out of the head,
        // so it never reads equal to `1.0.1` through
        // rpmvercmp's separator skipping.
        let mut head = base;
        let mut tail_start = None;
        while let Some((rest, tail)) = head.rsplit_once('-') {
            let word = tail
                .chars()
                .take_while(|c| c.is_ascii_alphabetic())
                .collect::<String>()
                .to_ascii_lowercase();
            if !STABLE_SUFFIXES.contains(&word.as_str())
                && !tail.starts_with(|c: char| c.is_ascii_digit())
            {
                break;
            }
            tail_start = Some(rest.len() + 1);
            head = rest;
        }
        (head, tail_start.map(|start| &base[start..]))
    }
    // Build metadata carries no ordering meaning on
    // either side; the prerelease split already drops it
    // there, so the stable side drops it here too.
    let base_a = base_a.split('+').next().unwrap_or(base_a);
    let base_b = base_b.split('+').next().unwrap_or(base_b);
    let (head_a, tail_a) = strip_release_tail(base_a);
    let (head_b, tail_b) = strip_release_tail(base_b);
    // Stripped heads compare first, so the order is a
    // total order on (head, stable tail, prerelease): a
    // prerelease of one release (`1.0.0-rc1`) never
    // outranks a stable-tail spelling of the same
    // release (`1.0-patch1`) through the trailing-zero
    // head spelling, which would order rc below plain
    // below patch below rc. The stable tail is decisive
    // only when the heads name the same release; a
    // higher head wins over any tail on a lower one.
    // Fold trailing zero segments before comparing heads:
    // equality alone is intransitive against letter or
    // snapshot suffixes (`1.0` == `1.0.0` yet
    // `1.0` < `1.0a` < `1.0.0` under raw rpmvercmp).
    fn normalize_head(head: &str) -> String {
        // Drop zero segments that precede only a suffix
        // (`1.0.0` -> `1`, `1.0a`/`1.0.a` -> `1a`/`1.a`,
        // `1.0~rc1` -> `1~rc1`), never a zero segment
        // before a later numeric segment (`1.0.1` stays).
        let mut head = head.to_string();
        loop {
            let bytes = head.as_bytes();
            let mut cut = None;
            for index in 0..bytes.len() {
                if !matches!(bytes[index], b'.' | b'_' | b'-') || index == 0 {
                    continue;
                }
                let mut end = index + 1;
                while end < bytes.len() && bytes[end] == b'0' {
                    end += 1;
                }
                let suffix = if end < bytes.len() && matches!(bytes[end], b'.' | b'_' | b'-') {
                    end + 1
                } else {
                    end
                };
                if end > index + 1
                    && (suffix >= bytes.len()
                        || matches!(bytes[suffix], b'~' | b'^')
                        || bytes[suffix].is_ascii_alphabetic())
                {
                    cut = Some((index, end));
                    break;
                }
            }
            match cut {
                Some((index, end)) => head.replace_range(index..end, ""),
                None => return head,
            }
        }
    }
    let head_ordering = rpmvercmp(&normalize_head(head_a), &normalize_head(head_b));
    if head_ordering != Ordering::Equal {
        return head_ordering;
    }
    let tail_ordering = match (tail_a, tail_b) {
        (None, None) => Ordering::Equal,
        (None, Some(_)) => Ordering::Less,
        (Some(_), None) => Ordering::Greater,
        (Some(tail_a), Some(tail_b)) => {
            // One normalized ordering for tails, as for
            // heads: zero-folded equality beside raw
            // rpmvercmp cycles (`sp1` == `sp1.0`, yet only
            // one of them sorts below `sp1.final`).
            let tail_a = normalize_head(&tail_a.to_ascii_lowercase());
            let tail_b = normalize_head(&tail_b.to_ascii_lowercase());
            rpmvercmp(&tail_a, &tail_b)
        }
    };
    if tail_ordering != Ordering::Equal {
        return tail_ordering;
    }
    match (pre_a, pre_b) {
        (None, Some(_)) => Ordering::Greater,
        (Some(_), None) => Ordering::Less,
        (Some(suffix_a), Some(suffix_b)) => {
            let suffix_a = normalize_head(&suffix_a.to_ascii_lowercase());
            let suffix_b = normalize_head(&suffix_b.to_ascii_lowercase());
            rpmvercmp(&suffix_a, &suffix_b)
        }
        (None, None) => Ordering::Equal,
    }
}

/// True when two candidate spellings name the same
/// update under candidate ordering (`1.0` and `1.0.0`
/// are one update, neither newer): the equality every
/// same-update park/decline check reads, so it can
/// never disagree with `is_newer`.
pub(crate) fn same_candidate(a: &str, b: &str) -> bool {
    compare_candidate(a, b) == Ordering::Equal
}

/// True if `candidate` is a newer version than `current`.
/// Prerelease-aware: stable `2.0` is newer than the
/// `2.0-rc1` candidate filed before it, and the rc is
/// never newer than the stable release.
pub fn is_newer(candidate: &str, current: &str) -> bool {
    compare_candidate(candidate, current) == Ordering::Greater
}

/// True when `current` has landed at or past `candidate`:
/// EVR `current >= candidate`. The one landed predicate the
/// dispatch gate, the submitter's stranded/landed re-check,
/// the queue's devel dedup and the worker's dedup all read —
/// equality of spellings is not landedness: devel at 1.0 with
/// a 0.9 candidate has landed past it, and filing the
/// candidate would be a downgrade.
pub fn landed_at_or_past(current: &str, candidate: &str) -> bool {
    compare_candidate(current, candidate) != Ordering::Less
}

/// `version` without a leading `v`/`V` tag prefix: a
/// candidate read as `v2.0` names the same release as
/// `2.0`, whichever side carries the prefix. Only a
/// prefix before a digit strips, so `version1` keeps
/// its spelling.
pub(crate) fn strip_version_prefix(version: &str) -> &str {
    let bytes = version.as_bytes();
    if bytes.len() > 1 && matches!(bytes[0], b'v' | b'V') && bytes[1].is_ascii_digit() {
        &version[1..]
    } else {
        version
    }
}

/// The `Version:` field of one spec line, when the line sets it.
/// The tag matches ASCII-casefolded. A trailing comment is not
/// part of the version: the value is the first whitespace token
/// after the tag. This is the one reader both the Factory path
/// and the review-queue bump classifier use, so both read
/// comments the same way: `Version: 1.1 # comment` reads as
/// `1.1`, never as newer than `Version: 1.1` through rpmvercmp.
/// A macro value (`%{major}.%{minor}`) is returned as written:
/// it is not a version on its own, and callers that need a
/// concrete version expand it through `parse_spec_version`.
pub fn spec_version_line(line: &str) -> Option<String> {
    spec_tag_line(line, "version:")
}

/// The `Release:` field of one spec line, when the line sets
/// it: the same casefolded reader as `spec_version_line`, so
/// every consumer of the spec tag grammar agrees on the tag.
pub fn spec_release_line(line: &str) -> Option<String> {
    spec_tag_line(line, "release:")
}

/// The `Epoch:` field of one spec line, when the line sets
/// it: the same casefolded reader as `spec_version_line`.
pub fn spec_epoch_line(line: &str) -> Option<String> {
    spec_tag_line(line, "epoch:")
}

/// The first token of a spec tag value: whitespace ends
/// it, except inside a `%{...}` macro, whose body may
/// carry spaces (`%{defined dist}`). A `#` glued to the
/// token is part of it (`1.0#x`, a URL fragment), never a
/// comment truncation; a whitespace-separated `#`
/// comment ends the token through the whitespace. This
/// is the one token reader every spec tag value uses.
fn spec_value_token(rest: &str) -> &str {
    let rest = rest.trim_ascii_start();
    let mut nesting = 0usize;
    let mut previous = '\0';
    for (offset, ch) in rest.char_indices() {
        match ch {
            '{' if previous == '%' => nesting += 1,
            '}' => nesting = nesting.saturating_sub(1),
            '#' if nesting == 0 && offset == 0 => return &rest[..offset],
            ch if nesting == 0 && ch.is_ascii_whitespace() => return &rest[..offset],
            _ => {}
        }
        previous = ch;
    }
    rest
}

/// Strip an ASCII prefix matched case-insensitively, without
/// lowercasing (and allocating) the whole line just to match
/// its head. The prefix is ASCII, so a head that is not on a
/// char boundary at the prefix length cannot match it.
pub(crate) fn strip_ascii_case_prefix<'a>(text: &'a str, prefix: &str) -> Option<&'a str> {
    let head = text.get(..prefix.len())?;
    head.eq_ignore_ascii_case(prefix)
        .then(|| &text[prefix.len()..])
}

/// The rest of a keyword line (`%define`, `%bcond_with`, ...):
/// the keyword matches ASCII-casefolded at the head of the
/// trimmed line when whitespace or the end of the line follows
/// it. A bare keyword at the end of the line therefore matches
/// and yields an empty rest — the keyword is present, it just
/// carries no following name, so the name readers find none. A
/// glued spelling (`%defineversion`, `%bcond_withfoo`) is not a
/// keyword match at all: it is a macro invocation, and yields
/// `None`, as does a line that does not carry the keyword.
fn strip_spec_keyword<'a>(line: &'a str, keyword: &str) -> Option<&'a str> {
    let after_keyword = strip_ascii_case_prefix(line.trim_ascii_start(), keyword)?;
    (after_keyword.is_empty() || after_keyword.starts_with(|c: char| c.is_ascii_whitespace()))
        .then_some(after_keyword)
}

/// The macro name of a keyword line: the first word after the
/// keyword, or `None` when the line does not carry the keyword
/// or carries it bare at the end of the line, with no name
/// following it (see `strip_spec_keyword`).
fn spec_keyword_name(line: &str, keyword: &str) -> Option<String> {
    strip_spec_keyword(line, keyword)?
        .split_ascii_whitespace()
        .next()
        .map(str::to_string)
}

/// One `Tag:` spec line as present or not: `None` when the
/// line does not carry the tag, `Some(None)` when the tag
/// stands present but empty (a comment-only value is empty),
/// `Some(Some(value))` for the first token after the tag.
/// The tag matches ASCII-casefolded and a trailing comment
/// is not part of the value. Present-empty must stay
/// distinguishable from absent: an empty `Epoch:` is
/// malformed, never an absent epoch 0.
fn spec_tag_presence(line: &str, tag: &str) -> Option<Option<String>> {
    let trimmed = line.trim_ascii_start();
    let rest = strip_ascii_case_prefix(trimmed, tag)?;
    let value = spec_value_token(rest);
    Some((!value.is_empty()).then(|| value.to_string()))
}

/// The value of one `Tag:` spec line, `None` when the line
/// does not carry the tag or carries it empty.
fn spec_tag_line(line: &str, tag: &str) -> Option<String> {
    spec_tag_presence(line, tag).flatten()
}

/// True for a version value that names the `version` macro
/// (`%{version}` / `%version`, either case) instead of stating
/// a version.
pub fn is_version_macro_reference(value: &str) -> bool {
    value.eq_ignore_ascii_case("%{version}") || value.eq_ignore_ascii_case("%version")
}

/// `value` with a trailing `#` comment stripped: a `#`
/// at the start or after whitespace, outside a `%{...}`
/// macro, starts the comment. A `#` glued to the value
/// (`%define dist .fc#x`) is part of it, so the value
/// fails closed downstream instead of truncating to a
/// plausible prefix.
fn strip_spec_comment(value: &str) -> &str {
    let mut nesting = 0usize;
    let mut previous = '\0';
    for (offset, ch) in value.char_indices() {
        match ch {
            '{' if previous == '%' => nesting += 1,
            '}' => nesting = nesting.saturating_sub(1),
            '#' if nesting == 0 && (offset == 0 || previous.is_ascii_whitespace()) => {
                return &value[..offset];
            }
            _ => {}
        }
        previous = ch;
    }
    value
}

/// One `%define` / `%global` line: `(name, value, global)`,
/// the value `None` when the definition carries none, or
/// `None` when the line is not a definition. The keyword matches
/// ASCII-casefolded with whitespace or the end of the line after
/// it (`%defineversion` is a macro invocation, not a definition,
/// and a bare `%define` matches the keyword but names nothing,
/// so it defines nothing either);
/// the name is one word and the value is the rest of the line
/// with a trailing comment stripped. This is the one macro
/// definition reader: the `Version:` expansion below and the
/// Source0 resolution both read definitions through it.
fn spec_macro_definition_parts(line: &str) -> Option<(String, Option<String>, bool)> {
    let (after_keyword, global) = match strip_spec_keyword(line, "%define") {
        Some(rest) => (rest, false),
        None => (strip_spec_keyword(line, "%global")?, true),
    };
    let mut parts = after_keyword.split_ascii_whitespace();
    let name = parts.next()?;
    let rest = after_keyword.trim_ascii_start();
    let rest = rest[name.len()..].trim_ascii_start();
    let value = strip_spec_comment(rest).trim_ascii();
    let value = if value.is_empty() {
        None
    } else {
        Some(value.to_string())
    };
    Some((name.to_string(), value, global))
}

/// The macro name of one `%undefine` line, or `None` when the
/// line is not an undefinition. The keyword boundary is the
/// definition reader's: a bare `%undefine` matches but names
/// nothing, a glued `%undefineversion` does not match.
fn spec_macro_undefinition(line: &str) -> Option<String> {
    spec_keyword_name(line, "%undefine")
}

/// True for a `%define` / `%global` / `%undefine` whose macro
/// name is exactly `version` (either case) — whether or not
/// it carries a value.
pub fn is_spec_version_macro(line: &str) -> bool {
    spec_macro_definition_parts(line)
        .is_some_and(|(name, _, _)| name.eq_ignore_ascii_case("version"))
        || spec_macro_undefinition(line).is_some_and(|name| name.eq_ignore_ascii_case("version"))
}

/// The value of a `%define` / `%global version` definition: the
/// first whitespace token after the macro name, with a trailing
/// comment stripped — the same shape as `spec_version_line`.
/// None when the line does not define the `version` macro, or
/// when it defines it with no value.
pub fn spec_version_macro_value(line: &str) -> Option<String> {
    let (name, value, _) = spec_macro_definition_parts(line)?;
    if !name.eq_ignore_ascii_case("version") {
        return None;
    }
    let value = value?;
    let token = spec_value_token(&value);
    (!token.is_empty()).then(|| token.to_string())
}

/// A spec section header line (`%description`, `%changelog`,
/// ...): `Some(true)` for `%changelog`, `Some(false)` for any
/// other section, `None` when the line is not a section
/// header. The name matches ASCII-casefolded. This is the one
/// section list: the preamble readers below stop at the first
/// header, and the review-queue diff classifier resets its
/// `%changelog` tracking on it.
pub(crate) fn spec_section_header(content: &str) -> Option<bool> {
    let trimmed = content.trim_ascii();
    if !trimmed.starts_with('%') || trimmed.starts_with("%{") {
        return None;
    }
    let name = trimmed[1..].split_ascii_whitespace().next().unwrap_or("");
    if name.eq_ignore_ascii_case("changelog") {
        return Some(true);
    }
    let is_section = [
        "description",
        "prep",
        "build",
        "install",
        "check",
        "files",
        "post",
        "pre",
        "preun",
        "postun",
        "pretrans",
        "posttrans",
        "package",
        "triggerin",
        "triggerun",
        "triggerpostun",
        "filetriggerin",
        "filetriggerun",
        "filetriggerpostun",
        "transfiletriggerin",
        "transfiletriggerun",
        "transfiletriggerpostun",
        "verifyscript",
        "clean",
        "patchlist",
        "sourcelist",
        "generate_buildrequires",
    ]
    .iter()
    .any(|section| name.eq_ignore_ascii_case(section));
    is_section.then_some(false)
}

/// True for a conditional-opening directive: `%if` /
/// `%ifarch` / `%ifnarch` / `%ifos` / `%ifnos`, spaced or
/// with the expression glued to the keyword
/// (`%if0%{?fedora}`, `%if(%{defined foo})`). A glued
/// spelling is the keyword when what follows starts an
/// expression -- a digit (`%if0%{?fedora}`), `(`, `%`, an
/// operator -- while a letter or `_` makes a longer macro
/// invocation (`%iffoo`), never a guard. `%else` /
/// `%elif` (glued or spaced) open nothing: the branch stays at the depth
/// the `%if` opened, so they need no handling here.
pub(crate) fn spec_if_directive(directive: &str) -> bool {
    if ["%if", "%ifarch", "%ifnarch", "%ifos", "%ifnos"]
        .iter()
        .any(|candidate| directive.eq_ignore_ascii_case(candidate))
    {
        return true;
    }
    match strip_ascii_case_prefix(directive, "%if") {
        Some(rest) => rest
            .chars()
            .next()
            .is_some_and(|ch| !ch.is_ascii_alphabetic() && ch != '_'),
        None => false,
    }
}

/// The spec preamble: every line before the first section
/// header, each paired with whether an `%if` guard covers it.
/// Defines and tags in a section body (`%build`, `%description`,
/// a subpackage's `%package` preamble, the `%changelog`) are
/// not preamble facts and never reach the readers; a guarded
/// line is marked so the readers can refuse to trust it
/// instead of evaluating the condition.
pub(crate) fn spec_preamble_lines(spec_text: &str) -> Vec<(&str, bool)> {
    let mut lines = Vec::new();
    let mut depth = 0usize;
    for line in spec_text.lines() {
        if spec_section_header(line).is_some() {
            break;
        }
        lines.push((line, depth > 0));
        let directive = line.split_ascii_whitespace().next().unwrap_or("");
        if spec_if_directive(directive) {
            depth += 1;
        } else if directive.eq_ignore_ascii_case("%endif") {
            depth = depth.saturating_sub(1);
        }
    }
    lines
}

/// How the collect resolves a macro defined more
/// than once without a guard: the `Version:` reader takes the
/// last definition, as RPM does; the Source0 reader treats
/// differing duplicates as ambiguous, so a source built from
/// either reading stays macro-tainted instead of picking one.
/// The policy also states the reader, which is why it controls
/// version preservation in expansion (see
/// [`MacroDuplicatePolicy::preserve_version`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MacroDuplicatePolicy {
    LastWins,
    Ambiguous,
}

impl MacroDuplicatePolicy {
    /// Whether expansion leaves `%{version}` as written. The
    /// Source0 reader (`Ambiguous`) reads the tag scheme from
    /// the literal reference, so expanding it would erase the
    /// scheme it classifies by; the `Version:` reader
    /// (`LastWins`) expands it like any other macro, since the
    /// version value is what it is reading.
    fn preserve_version(self) -> bool {
        matches!(self, MacroDuplicatePolicy::Ambiguous)
    }
}

/// One `%bcond_with` / `%bcond_without` line: `(name, with)`,
/// or `None` when the line is neither. The keyword boundary is
/// the definition reader's: a bare `%bcond_with` matches but
/// names nothing, a glued `%bcond_withfoo` does not match.
fn spec_bcond(line: &str) -> Option<(String, bool)> {
    // `%bcond_without` first: it carries `%bcond_with` as a
    // prefix.
    if let Some(name) = spec_keyword_name(line, "%bcond_without") {
        return Some((name, false));
    }
    spec_keyword_name(line, "%bcond_with").map(|name| (name, true))
}

/// One `%bcond_override_default` line's macro name, or
/// `None` when the line is not one. Same keyword boundary as
/// the other readers: bare matches with no name, glued does
/// not match.
fn spec_bcond_override(line: &str) -> Option<String> {
    spec_keyword_name(line, "%bcond_override_default")
}

/// The macro a preamble tag line defines, with its value:
/// the preamble tags define their macros (`%name`,
/// `%version`, `%epoch`, `%summary`, `%SOURCE0`, ...) where
/// they stand. The value is the first token, except the
/// whole-line tags (`Summary:`, `License:`, `Group:`,
/// `Vendor:`, `Distribution:`, `Packager:`), whose macro
/// is the whole line. Numbered `Source<n>:` / `Patch<n>:`
/// tags seed `SOURCE<n>` / `PATCH<n>`; the bare tags are
/// number 0. The value is `None` for a tag standing
/// empty, so the empty tag still takes its slot instead
/// of a later duplicate silently winning.
fn spec_tag_macro(line: &str) -> Option<(String, Option<String>)> {
    let trimmed = line.trim_ascii_start();
    // The ASCII-casefolded head match the other tag readers
    // use, without lowercasing the whole line: a non-ASCII
    // character straddling a tag length cannot match and
    // must not panic on the boundary.
    for (tag, macro_name) in [
        ("summary:", "summary"),
        ("license:", "license"),
        ("group:", "group"),
        ("vendor:", "vendor"),
        ("distribution:", "distribution"),
        ("packager:", "packager"),
    ] {
        if let Some(rest) = strip_ascii_case_prefix(trimmed, tag) {
            let value = strip_spec_comment(rest).trim_ascii();
            return Some((
                macro_name.to_string(),
                (!value.is_empty()).then(|| value.to_string()),
            ));
        }
    }
    for (tag, macro_name) in [
        ("name:", "name"),
        ("version:", "version"),
        ("release:", "release"),
        ("url:", "url"),
        ("buildarch:", "buildarch"),
    ] {
        if strip_ascii_case_prefix(trimmed, tag).is_some() {
            return Some((macro_name.to_string(), spec_tag_line(line, tag)));
        }
    }
    // The epoch seed reads through the one epoch tag reader.
    if strip_ascii_case_prefix(trimmed, "epoch:").is_some() {
        return Some(("epoch".to_string(), spec_epoch_line(line)));
    }
    for (prefix, macro_prefix) in [("source", "SOURCE"), ("patch", "PATCH")] {
        let Some(rest) = strip_ascii_case_prefix(trimmed, prefix) else {
            continue;
        };
        let digits = rest.len() - rest.trim_start_matches(|c: char| c.is_ascii_digit()).len();
        if !rest[digits..].starts_with(':') {
            continue;
        }
        let number = rest[..digits].trim_start_matches('0');
        let number = if number.is_empty() { "0" } else { number };
        let value = spec_value_token(&rest[digits + 1..]);
        return Some((
            format!("{macro_prefix}{number}"),
            (!value.is_empty()).then(|| value.to_string()),
        ));
    }
    None
}

/// How one macro stands while the preamble is collected.
#[derive(Clone, PartialEq)]
enum CollectState {
    Value(String),
    // Guarded: the value in force depends on a condition
    // this reader does not evaluate.
    Guarded,
    // Defined twice with different text under the
    // ambiguous-duplicates policy.
    Ambiguous,
}

/// True for a tag seed value RPM would accept for that
/// tag: an epoch is digits, a version/release carries
/// only alphanumerics and `. _ + ~ ^`. A seed outside
/// that (`Epoch: 1:2`, `Release: 1-2`) is unresolvable
/// instead of a macro expanding into other slots as a
/// plausible value RPM would reject.
fn valid_tag_seed(macro_name: &str, value: &str) -> bool {
    match macro_name {
        "epoch" => !value.is_empty() && value.chars().all(|c| c.is_ascii_digit()),
        "version" | "release" => {
            !value.is_empty()
                && value
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '+' | '~' | '^'))
        }
        _ => true,
    }
}

/// The collect-wide expansion budget: work and retained
/// snapshot/seed bytes spent so far in one
/// collect pass.
#[derive(Default)]
struct CollectBudget {
    expansions: usize,
    retained_bytes: usize,
}

/// The most macro expansions one collect spends across
/// every `%global` snapshot and tag seed together.
const MAX_COLLECT_MACRO_EXPANSIONS: usize = MAX_MACRO_EXPANSIONS;

/// The most expanded bytes one collect retains across
/// every snapshot and seed together: a few large
/// snapshots fit, a preamble of them does not.
const MAX_COLLECT_RETAINED_BYTES: usize = 4 * MAX_EXPANDED_SPEC_VALUE_BYTES;

/// Collect the preamble's `%define` / `%global` definitions
/// into the map the expander reads. An empty
/// definition defines the macro as empty, clearing any
/// earlier value; `%undefine` removes it. A guarded
/// definition or undefinition makes the macro unresolvable
/// (`None` in the map, so uses stay literal) unless it
/// restates the literal value already in force: the
/// condition is not evaluated, so neither branch of an
/// `%if`/`%else` pair can be trusted, while an unguarded
/// definition after the guard overwrites either branch and
/// resolves again. The preamble tags seed their macros in
/// order, and `%bcond_with` / `%bcond_without` follow RPM's
/// `with_<name>` model.
/// The collected definitions plus the frozen tag values:
/// the first unguarded tag's expanded value per tag macro,
/// removed when a guarded tag conflicts with it. The tag
/// value stays the tag's even when a later `%define`
/// overrides the macro.
pub(crate) fn collect_spec_macros_and_tags(
    lines: &[(&str, bool)],
    policy: MacroDuplicatePolicy,
) -> (
    std::collections::HashMap<String, Option<String>>,
    std::collections::HashMap<String, String>,
) {
    type State = CollectState;
    // The expansion map, kept in step with `defs` on every
    // mutation so a `%global` snapshot borrows it instead of
    // cloning every definition per global.
    fn sync(
        snapshot: &mut std::collections::HashMap<String, Option<String>>,
        key: &str,
        state: Option<&State>,
    ) {
        match state {
            Some(State::Value(value)) => {
                snapshot.insert(key.to_string(), Some(value.clone()));
            }
            Some(State::Guarded | State::Ambiguous) => {
                snapshot.insert(key.to_string(), None);
            }
            None => {
                snapshot.remove(key);
            }
        }
    }
    fn apply_define(
        defs: &mut std::collections::HashMap<String, State>,
        snapshot: &mut std::collections::HashMap<String, Option<String>>,
        key: String,
        value: &str,
        guarded: bool,
        policy: MacroDuplicatePolicy,
    ) {
        let next = if guarded {
            match defs.get(&key) {
                // Restating the literal value in force changes
                // nothing either way. A body carrying macro
                // references is no restatement: what it
                // references can still change.
                Some(State::Value(existing)) if existing == value && !value.contains('%') => {
                    return;
                }
                Some(State::Ambiguous) => return,
                _ => State::Guarded,
            }
        } else {
            match (policy, defs.get(&key)) {
                (MacroDuplicatePolicy::Ambiguous, Some(State::Value(existing)))
                    if existing != value =>
                {
                    State::Ambiguous
                }
                (MacroDuplicatePolicy::Ambiguous, Some(State::Ambiguous)) => return,
                _ => State::Value(value.to_string()),
            }
        };
        sync(snapshot, &key, Some(&next));
        defs.insert(key, next);
    }
    fn apply_undefine(
        defs: &mut std::collections::HashMap<String, State>,
        snapshot: &mut std::collections::HashMap<String, Option<String>>,
        key: &str,
        guarded: bool,
    ) {
        if key == "nil" {
            // `%{nil}` is RPM's empty macro; undefining it
            // must not leave the expander reading it as
            // defined. A guarded tombstone fails closed.
            defs.insert(key.to_string(), State::Guarded);
            sync(snapshot, key, Some(&State::Guarded));
            return;
        }
        if guarded {
            match defs.get(key) {
                // Removing an absent macro, or one already
                // unresolvable, changes nothing either way.
                None | Some(State::Guarded | State::Ambiguous) => {}
                Some(State::Value(_)) => {
                    defs.insert(key.to_string(), State::Guarded);
                    sync(snapshot, key, Some(&State::Guarded));
                }
            }
        } else {
            defs.remove(key);
            sync(snapshot, key, None);
        }
    }
    let mut defs: std::collections::HashMap<String, State> = std::collections::HashMap::new();
    let mut snapshot: std::collections::HashMap<String, Option<String>> =
        std::collections::HashMap::new();
    // Tag macros already seeded unguarded: a define or
    // undefine of the macro clears the seed, the macro is
    // the define's from there. The frozen slot is
    // separate: the first unguarded tag takes it for
    // good, whatever defines or duplicate tags follow,
    // and every guarded tag value counts against it —
    // `None` here is a poisoned slot, where guarded tags
    // disagreed with each other, so no unguarded value
    // can match them all. A define never erases a
    // guarded tag that may already have taken the slot.
    let mut seeded_tags: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut guarded_slot_tags: std::collections::HashMap<String, Option<Option<String>>> =
        std::collections::HashMap::new();
    let mut slot_tags: std::collections::HashSet<String> = std::collections::HashSet::new();
    // `%bcond_override_default` names whose `with_<name>`
    // stays unresolvable through a later bcond.
    let mut overridden_bconds: std::collections::HashSet<String> = std::collections::HashSet::new();
    // One budget for the whole collect: every `%global`
    // snapshot and tag seed draws on it, so neither the
    // expansion work nor the retained snapshot bytes scale
    // with the preamble line count.
    let mut budget = CollectBudget::default();
    let mut tag_values: std::collections::HashMap<String, String> =
        std::collections::HashMap::new();
    for (line, guarded) in lines {
        if let Some(name) = spec_macro_undefinition(line) {
            seeded_tags.remove(&name);
            if !*guarded && let Some(bcond) = name.strip_prefix("with_") {
                overridden_bconds.remove(bcond);
            }
            // The `version` macro also answers to its canonical
            // lowercase name, whichever case named it.
            if policy == MacroDuplicatePolicy::LastWins && name.eq_ignore_ascii_case("version") {
                apply_undefine(&mut defs, &mut snapshot, "version", *guarded);
            }
            apply_undefine(&mut defs, &mut snapshot, &name, *guarded);
        } else if let Some((name, value, global)) = spec_macro_definition_parts(line) {
            if !*guarded && let Some(bcond) = name.strip_prefix("with_") {
                overridden_bconds.remove(bcond);
            }
            let value = value.unwrap_or_default();
            // RPM timing: a `%global` body expands when it is
            // defined, a `%define` body when it is used. An
            // unguarded global therefore snapshots the
            // definitions in force here — a later redefinition
            // or undefinition cannot change it, while a macro
            // not yet defined (or an escaped `%%{name}`, whose
            // escape the snapshot consumes) stays literal in
            // the snapshot and expands at use. A snapshot that
            // captured a value this reader cannot know —
            // guarded, ambiguous, rpm-evaluated, over budget,
            // even through another define — is unresolvable
            // like a guarded definition, never laundered into
            // a plausible value by a later redefinition. The
            // Source0 reader keeps `%{version}` literal
            // through the snapshot, as it does at use.
            let (value, guarded) = if global && !guarded {
                match expand_spec_macros_checked(
                    &value,
                    &snapshot,
                    policy.preserve_version(),
                    &mut budget,
                ) {
                    Some(expanded) => (expanded, false),
                    None => (value, true),
                }
            } else {
                (value, *guarded)
            };
            // A define after a tag overrides the tag's macro
            // outright, in either duplicate policy: the seed
            // is not a competing definition. The seed stays
            // in force until here, so a `%global` snapshot
            // above expands against it, and a guarded define
            // restating it exactly changes nothing either
            // way instead of losing the seeded value.
            let restates_seed = guarded
                && seeded_tags.contains(name.as_str())
                && !value.contains('%')
                && matches!(defs.get(&name), Some(State::Value(existing)) if *existing == value);
            if seeded_tags.contains(name.as_str()) && !restates_seed {
                defs.remove(&name);
                sync(&mut snapshot, &name, None);
                seeded_tags.remove(&name);
            }
            if policy == MacroDuplicatePolicy::LastWins && name.eq_ignore_ascii_case("version") {
                apply_define(
                    &mut defs,
                    &mut snapshot,
                    "version".to_string(),
                    &value,
                    guarded,
                    policy,
                );
            }
            apply_define(&mut defs, &mut snapshot, name, &value, guarded, policy);
        } else if let Some((name, with)) = spec_bcond(line) {
            if overridden_bconds.contains(&name) {
                // An override already flipped this default
                // to a value this reader does not evaluate:
                // the bcond does not resolve it back.
                let key = format!("with_{name}");
                if !matches!(defs.get(&key), Some(State::Ambiguous)) {
                    defs.insert(key.clone(), State::Guarded);
                    sync(&mut snapshot, &key, Some(&State::Guarded));
                }
                continue;
            }
            // RPM's model: `%bcond_without foo` defines
            // `with_foo` unless `_without_foo` is defined,
            // `%bcond_with foo` defines `with_foo` only when
            // `_with_foo` is defined, and `%{without foo}`
            // reads "not defined with_foo" — there is no
            // `without_foo` macro.
            let (gate, define_when_defined) = if with {
                (format!("_with_{name}"), true)
            } else {
                (format!("_without_{name}"), false)
            };
            let define = match defs.get(&gate) {
                Some(State::Value(_)) => Some(define_when_defined),
                Some(State::Guarded | State::Ambiguous) => None,
                None => Some(!define_when_defined),
            };
            match define {
                Some(true) => apply_define(
                    &mut defs,
                    &mut snapshot,
                    format!("with_{name}"),
                    "1",
                    *guarded,
                    policy,
                ),
                Some(false) => {}
                None => apply_define(
                    &mut defs,
                    &mut snapshot,
                    format!("with_{name}"),
                    "1",
                    true,
                    policy,
                ),
            }
        } else if let Some(name) = spec_bcond_override(line) {
            // `%bcond_override_default` can flip the default
            // this reader does not evaluate: `with_<name>`
            // becomes unresolvable instead of guessed, even
            // when it already reads as the default value.
            overridden_bconds.insert(name.clone());
            let key = format!("with_{name}");
            if !matches!(defs.get(&key), Some(State::Ambiguous)) {
                defs.insert(key.clone(), State::Guarded);
                sync(&mut snapshot, &key, Some(&State::Guarded));
            }
        } else if let Some((macro_name, token)) = spec_tag_macro(line) {
            // The preamble tags define their macros where
            // they stand, so a `%global` after them snapshots
            // the tag value and `%{defined version}` sees the
            // tag. The token expands against the definitions
            // in force here; a guarded tag, or a token this
            // reader cannot resolve, seeds an unresolvable
            // macro. The first unguarded tag wins the frozen
            // slot; a guarded tag conflicting with the
            // unguarded one makes the macro unresolvable in
            // either order.
            if !*guarded && slot_tags.contains(&macro_name) {
                continue;
            }
            let expanded = token.and_then(|token| {
                expand_spec_macros_checked(
                    &token,
                    &snapshot,
                    policy.preserve_version(),
                    &mut budget,
                )
                .filter(|value| valid_tag_seed(&macro_name, value))
            });
            if *guarded {
                // Two conflicts, checked separately. The
                // slot: a guarded tag naming a different
                // value than the frozen slot may have taken
                // it, so the slot is unresolvable. The
                // macro: a guarded tag standing alone, or
                // restating the slot after the macro
                // diverged, leaves definedness
                // branch-dependent. Only restating both the
                // slot and the value already in force is no
                // conflict.
                let slot_conflict = match (&expanded, tag_values.get(&macro_name)) {
                    (Some(value), Some(slot)) => slot != value,
                    (Some(_), None) => slot_tags.contains(&macro_name),
                    (None, _) => slot_tags.contains(&macro_name),
                };
                let macro_conflict = !matches!(
                    (&expanded, defs.get(&macro_name)),
                    (Some(value), Some(State::Value(existing))) if existing == value
                );
                match guarded_slot_tags.get(&macro_name) {
                    None => {
                        guarded_slot_tags.insert(macro_name.clone(), Some(expanded));
                    }
                    Some(Some(previous)) if *previous != expanded => {
                        guarded_slot_tags.insert(macro_name.clone(), None);
                    }
                    _ => {}
                }
                if slot_conflict {
                    tag_values.remove(&macro_name);
                }
                if macro_conflict && !matches!(defs.get(&macro_name), Some(State::Ambiguous)) {
                    defs.insert(macro_name.clone(), State::Guarded);
                    sync(&mut snapshot, &macro_name, Some(&State::Guarded));
                }
            } else {
                slot_tags.insert(macro_name.clone());
                seeded_tags.insert(macro_name.clone());
                let guarded_conflict = match guarded_slot_tags.get(&macro_name) {
                    Some(Some(guarded_value)) => guarded_value != &expanded,
                    Some(None) => true,
                    None => false,
                };
                match expanded {
                    Some(value) if !guarded_conflict => {
                        tag_values.insert(macro_name.clone(), value.clone());
                        let state = State::Value(value);
                        sync(&mut snapshot, &macro_name, Some(&state));
                        defs.insert(macro_name, state);
                    }
                    _ => {
                        if !matches!(defs.get(&macro_name), Some(State::Ambiguous)) {
                            defs.insert(macro_name.clone(), State::Guarded);
                            sync(&mut snapshot, &macro_name, Some(&State::Guarded));
                        }
                    }
                }
            }
        }
    }
    (snapshot, tag_values)
}

/// The most bytes one macro-expanded spec value may carry.
/// The values expanded here are a `Version:`, a `Name:`, a
/// `URL:`, and a `Source0:` — all far under this in a real
/// spec; the budget exists so repeated macro references
/// cannot multiply the allocation.
const MAX_EXPANDED_SPEC_VALUE_BYTES: usize = 64 * 1024;

/// The deepest macro nesting expansion follows. A cycle or
/// a chain past this leaves the use literal, so the caller
/// fails closed instead of recursing without bound.
const MAX_MACRO_EXPANSION_DEPTH: usize = 32;

/// Expand the spec's own `%define` / `%global` macros in
/// `value`: `%{name}` and `%name` from the definitions,
/// `%{?name}` empty when undefined, `%{?name:value}` the
/// value when defined and empty when not, `%{!?name:value}`
/// the inverse, the bare `%{!?name}` empty either way, an
/// empty conditional value reading as the bare form, and
/// the `%{defined name}` / `%{undefined name}` /
/// `%{with name}` / `%{without name}` builtins answering
/// 1/0. A conditional value may itself carry macros. An
/// unknown plain macro, a definition recorded as `None`
/// (an ambiguous duplicate or a guarded definition), and
/// one rpm evaluates (`%(...)`, `%{lua`) stay literal, so
/// the caller fails closed instead of reading a
/// wrong-but-plausible value. `%%` is the escape for a
/// literal `%` and is never re-expanded. Expansion is
/// recursive, as RPM's is: a macro body expands in place
/// and the result is never rescanned, so a `%` an expansion
/// produces does not form a macro with the text after it
/// (`%{a}{b}` with `a` = `%` is the literal `%{b}`). With
/// `preserve_version`, `%{version}` is left as written: the
/// Source0 reader reads the tag scheme from it, while the
/// `Version:` reader expands it like any other macro. The
/// output is bounded (`MAX_EXPANDED_SPEC_VALUE_BYTES`)
/// and the work and retained bytes draw on the
/// collect-wide `budget`: repeated macro references
/// multiply, so a value that would grow past the budget
/// stays unresolved and the caller fails closed on it
/// instead of allocating the product. `None` when the
/// expansion captured a value this reader cannot know —
/// a guarded or ambiguous macro, one rpm evaluates, an
/// unexpandable form, or an over-budget expansion — so
/// the snapshot/seed is unresolvable instead of a literal
/// leftover a later redefinition could launder. A macro
/// not yet defined stays literal and is not unresolvable:
/// it expands at use, as RPM's snapshot does.
fn expand_spec_macros_checked(
    value: &str,
    defs: &std::collections::HashMap<String, Option<String>>,
    preserve_version: bool,
    budget: &mut CollectBudget,
) -> Option<String> {
    let max_expansions = MAX_COLLECT_MACRO_EXPANSIONS.saturating_sub(budget.expansions);
    let max_bytes = MAX_EXPANDED_SPEC_VALUE_BYTES
        .min(MAX_COLLECT_RETAINED_BYTES.saturating_sub(budget.retained_bytes));
    let mut expander = Expander::new(defs, preserve_version, max_bytes, max_expansions);
    let mut out: Vec<u8> = Vec::with_capacity(value.len().min(max_bytes));
    let expanded = expander.expand(value, 0, &mut out) && !expander.unresolved;
    // The work is spent either way; the bytes are retained
    // only on success.
    budget.expansions = budget.expansions.saturating_add(expander.expansions);
    if expanded {
        budget.retained_bytes = budget.retained_bytes.saturating_add(out.len());
        String::from_utf8(out).ok()
    } else {
        None
    }
}

/// The expansion with its output budget stated, for tests: every
/// append is checked against `max_bytes` before the buffer
/// grows, and an expansion that would exceed it returns the
/// input unresolved instead of the partial expansion.
#[cfg(test)]
fn expand_spec_macros_bounded(
    value: &str,
    defs: &std::collections::HashMap<String, Option<String>>,
    preserve_version: bool,
    max_bytes: usize,
) -> String {
    let mut expander = Expander::new(defs, preserve_version, max_bytes, MAX_MACRO_EXPANSIONS);
    let mut out: Vec<u8> = Vec::with_capacity(value.len().min(max_bytes));
    if expander.expand(value, 0, &mut out) {
        String::from_utf8(out)
            .unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned())
    } else {
        value.to_string()
    }
}

/// The most macro uses one expansion follows. The output
/// budget bounds bytes, not work: a doubling chain ending
/// in an empty macro expands exponentially many empty
/// leaves under it, so the uses are budgeted too and an
/// over-budget expansion stays unresolved.
const MAX_MACRO_EXPANSIONS: usize = 8192;

/// One recursive expansion: the definitions, the output
/// budget, the work budget, whether anything unresolvable
/// was captured along the way, and the per-macro
/// rpm-evaluated verdicts already computed.
struct Expander<'a> {
    defs: &'a std::collections::HashMap<String, Option<String>>,
    preserve_version: bool,
    max_bytes: usize,
    max_expansions: usize,
    expansions: usize,
    unresolved: bool,
    rpm_evaluated: std::collections::HashMap<String, bool>,
}

impl<'a> Expander<'a> {
    fn new(
        defs: &'a std::collections::HashMap<String, Option<String>>,
        preserve_version: bool,
        max_bytes: usize,
        max_expansions: usize,
    ) -> Self {
        Expander {
            defs,
            preserve_version,
            max_bytes,
            max_expansions,
            expansions: 0,
            unresolved: false,
            rpm_evaluated: std::collections::HashMap::new(),
        }
    }

    /// Append `chunk` only while the output stays within the
    /// budget; false means the expansion is over budget and
    /// the caller returns the input unresolved.
    fn append(&mut self, out: &mut Vec<u8>, chunk: &[u8]) -> bool {
        if chunk.len() > self.max_bytes.saturating_sub(out.len()) {
            self.unresolved = true;
            return false;
        }
        out.extend_from_slice(chunk);
        true
    }

    /// Whether rpm evaluates `name`'s definition
    /// (`%(...)`, `%{lua`), checked once per macro per
    /// expansion: the check scans the whole definition,
    /// so the scan charges the work budget by definition
    /// length — a fresh expander per snapshot or seed
    /// cannot rescan a large definition for free, and
    /// the collect-wide budget bounds the total. `None`
    /// when the charge runs the budget out. The
    /// definitions do not change during an expansion.
    fn def_is_rpm_evaluated(&mut self, name: &str) -> Option<bool> {
        if let Some(&evaluated) = self.rpm_evaluated.get(name) {
            return Some(evaluated);
        }
        let (evaluated, scanned) = match self.defs.get(name) {
            Some(Some(def)) => (def.contains("%(") || def.contains("%{lua"), def.len()),
            _ => (false, 0),
        };
        self.rpm_evaluated.insert(name.to_string(), evaluated);
        // Two `contains` scans of the definition.
        self.expansions += scanned / 32;
        if self.expansions > self.max_expansions {
            self.unresolved = true;
            return None;
        }
        Some(evaluated)
    }

    /// Count one macro use against the work budget; false
    /// when it runs out.
    fn count_expansion(&mut self) -> bool {
        self.expansions += 1;
        if self.expansions > self.max_expansions {
            self.unresolved = true;
            return false;
        }
        true
    }

    /// Expand `input` into `out`, recursively. False means a
    /// budget ran out; the caller discards the partial
    /// output and returns the original input unresolved.
    /// Byte-wise: the output is built from slices of the
    /// (valid UTF-8) input and definition values, so it
    /// stays valid UTF-8 without ever decoding a character.
    fn expand(&mut self, input: &str, depth: usize, out: &mut Vec<u8>) -> bool {
        // Charge the scan itself: a discarded conditional
        // body or a huge literal is work even when it
        // expands nothing.
        self.expansions += input.len() / 64;
        if self.expansions > self.max_expansions {
            self.unresolved = true;
            return false;
        }
        let bytes = input.as_bytes();
        let mut i = 0;
        // The matching `}` for every `{`, computed once on
        // the first braced opener (see `matching_braces`).
        let mut brace_matches: Option<std::collections::HashMap<usize, usize>> = None;
        while i < bytes.len() {
            if bytes[i] != b'%' {
                // Copy the literal run up to the next `%` whole.
                let start = i;
                while i < bytes.len() && bytes[i] != b'%' {
                    i += 1;
                }
                if !self.append(out, &bytes[start..i]) {
                    return false;
                }
                continue;
            }
            if i + 1 >= bytes.len() {
                return self.append(out, b"%");
            }
            if bytes[i + 1] == b'%' {
                // `%%` is the escape for a literal `%`: append
                // the percent and never re-expand it, so a
                // following `{name}` stays literal text.
                if !self.append(out, b"%") {
                    return false;
                }
                i += 2;
                continue;
            }
            if bytes[i + 1] == b'{' {
                // The matching close, counting nested braces
                // so a conditional value carrying a macro
                // (`%{?dist:%{sfx}}`) parses whole.
                let matches = brace_matches.get_or_insert_with(|| matching_braces(bytes));
                let Some(&close) = matches.get(&(i + 1)) else {
                    if !self.append(out, b"%") {
                        return false;
                    }
                    i += 1;
                    continue;
                };
                let inner = &input[i + 2..close];
                let literal = &input[i..=close];
                if !self.count_expansion() || !self.expand_braced(inner, literal, depth, out) {
                    return false;
                }
                i = close + 1;
                continue;
            }
            // Bare `%name`.
            let rest = &input[i + 1..];
            let len = rest
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .map(char::len_utf8)
                .sum::<usize>();
            if len == 0 {
                if !self.append(out, b"%") {
                    return false;
                }
                i += 1;
                continue;
            }
            let name = &rest[..len];
            let literal = &input[i..i + 1 + len];
            if !self.count_expansion() || !self.expand_plain(name, literal, depth, out) {
                return false;
            }
            i += 1 + len;
        }
        true
    }

    /// Expand one plain macro use (`%name` or `%{name}`):
    /// the definition, expanded recursively, or the literal
    /// use when the macro is unknown, unresolvable,
    /// rpm-evaluated, preserved, or nested past the depth
    /// bound. `%{nil}` is RPM's empty macro.
    fn expand_plain(&mut self, name: &str, literal: &str, depth: usize, out: &mut Vec<u8>) -> bool {
        if self.preserve_version && name == "version" {
            return self.append(out, literal.as_bytes());
        }
        // The definition borrows for `'a`, not for the
        // `&mut self` call, so it expands in place without
        // a per-reference clone.
        let defs = self.defs;
        match defs.get(name) {
            Some(Some(def)) if depth < MAX_MACRO_EXPANSION_DEPTH => {
                if self.def_is_rpm_evaluated(name) != Some(false) {
                    self.unresolved = true;
                    self.append(out, literal.as_bytes())
                } else {
                    self.expand(def, depth + 1, out)
                }
            }
            None if name == "nil" => true,
            Some(_) => {
                // Guarded/ambiguous, or nested past the depth
                // bound: captured unknown, not merely absent.
                self.unresolved = true;
                self.append(out, literal.as_bytes())
            }
            None => self.append(out, literal.as_bytes()),
        }
    }

    /// Expand one braced macro use, `inner` being the text
    /// between the braces and `literal` the whole
    /// `%{...}`: the conditional forms, the defined/with
    /// builtins, and plain `%{name}`. A form this reader
    /// does not expand (`%{lua:...}`, `%{name:value}`
    /// without the `?`) stays literal, so the caller fails
    /// closed.
    fn expand_braced(
        &mut self,
        inner: &str,
        literal: &str,
        depth: usize,
        out: &mut Vec<u8>,
    ) -> bool {
        // `%{defined name}`, `%{undefined name}`,
        // `%{with name}`, `%{without name}` answer 1/0:
        // `with` is "defined with_<name>", `without` its
        // negation. A guarded or ambiguous definition is
        // neither known-defined nor known-absent, so the use
        // stays literal. `%{nil}` counts as defined.
        let mut builtin_parts = inner.split_ascii_whitespace();
        let builtin_form = match (
            builtin_parts.next(),
            builtin_parts.next(),
            builtin_parts.next(),
        ) {
            (Some(builtin), Some(name), None)
                if matches!(builtin, "defined" | "undefined" | "with" | "without")
                    && valid_macro_name(name) =>
            {
                Some((builtin, name))
            }
            _ => None,
        };
        if let Some((builtin, name)) = builtin_form {
            let key = match builtin {
                "with" | "without" => format!("with_{name}"),
                _ => name.to_string(),
            };
            let answer = match self.defs.get(&key) {
                Some(Some(_)) => Some(true),
                None if builtin == "defined" || builtin == "undefined" => Some(name == "nil"),
                None => Some(false),
                Some(None) => None,
            };
            return match answer {
                Some(defined) => {
                    let yes = defined == matches!(builtin, "defined" | "with");
                    self.append(out, if yes { b"1" } else { b"0" })
                }
                None => {
                    self.unresolved = true;
                    self.append(out, literal.as_bytes())
                }
            };
        }
        let (negated, body) = match inner.strip_prefix("!?") {
            Some(rest) => (true, rest),
            None => (false, inner),
        };
        let (conditional, body) = match body.strip_prefix('?') {
            Some(rest) => (true, rest),
            None if negated => (true, body),
            None => (false, body),
        };
        let (name, conditional_value) = match body.split_once(':') {
            Some((name, text)) if conditional => {
                // An empty conditional value is the bare
                // form: `%{?name:}` expands the definition
                // itself.
                (name, (!text.is_empty()).then_some(text))
            }
            Some(_) => (body, None),
            None => (body, None),
        };
        if !valid_macro_name(name) {
            self.unresolved = true;
            return self.append(out, literal.as_bytes());
        }
        if !conditional {
            return self.expand_plain(name, literal, depth, out);
        }
        if self.preserve_version && name == "version" {
            return self.append(out, literal.as_bytes());
        }
        // `%{nil}` counts as defined (empty), so its
        // conditional forms take the defined branch.
        enum Definition<'a> {
            Defined(&'a str),
            Unresolvable,
            Undefined,
        }
        let defs = self.defs;
        let definition = match defs.get(name) {
            Some(Some(def)) => Definition::Defined(def),
            Some(None) => Definition::Unresolvable,
            None if name == "nil" => Definition::Defined(""),
            None => Definition::Undefined,
        };
        match (definition, negated, conditional_value) {
            // Defined: `%{?name:value}` expands the value,
            // `%{!?name...}` nothing, and the bare `%{?name}`
            // the definition itself — unless rpm evaluates
            // it.
            (Definition::Defined(_), false, Some(text)) if depth < MAX_MACRO_EXPANSION_DEPTH => {
                self.expand(text, depth + 1, out)
            }
            (Definition::Defined(_), true, _) => true,
            (Definition::Defined(def), false, None) if depth < MAX_MACRO_EXPANSION_DEPTH => {
                if self.def_is_rpm_evaluated(name) != Some(false) {
                    self.unresolved = true;
                    self.append(out, literal.as_bytes())
                } else {
                    self.expand(def, depth + 1, out)
                }
            }
            // Undefined: `%{?name...}` expands nothing,
            // `%{!?name:value}` the value, `%{!?name}`
            // nothing.
            (Definition::Undefined, false, _) => true,
            (Definition::Undefined, true, Some(text)) if depth < MAX_MACRO_EXPANSION_DEPTH => {
                self.expand(text, depth + 1, out)
            }
            (Definition::Undefined, true, None) => true,
            // A guarded or ambiguous definition: the branch
            // depends on a condition this reader does not
            // evaluate, except the bare negated form, which
            // is empty either way.
            (Definition::Unresolvable, true, None) => true,
            _ => {
                self.unresolved = true;
                self.append(out, literal.as_bytes())
            }
        }
    }
}

/// The matching `}` index for every `{` in `bytes` that
/// has one, counting nested braces. One stack pass:
/// searching from each braced opener instead rescans the
/// suffix per opener, quadratic on repeated unclosed
/// openers (`%{` repeated), and an unclosed opener charges
/// no macro use, so neither budget bounds that scanning.
/// A later opener can still match when an earlier one does
/// not (`%{unclosed %{a}`), so one failed search does not
/// settle the rest; the whole matching is computed once.
fn matching_braces(bytes: &[u8]) -> std::collections::HashMap<usize, usize> {
    let mut open: Vec<usize> = Vec::new();
    let mut matches = std::collections::HashMap::new();
    for (at, byte) in bytes.iter().enumerate() {
        match byte {
            b'{' => open.push(at),
            b'}' => {
                if let Some(start) = open.pop() {
                    matches.insert(start, at);
                }
            }
            _ => {}
        }
    }
    matches
}

/// True for a macro name this reader expands: non-empty,
/// ASCII alphanumerics and `_`.
fn valid_macro_name(name: &str) -> bool {
    !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Extract the Version field from a spec file, macro-expanded.
/// Returns None if absent or unresolvable. The tag matches
/// ASCII-casefolded through `spec_version_line`; the value
/// expands through the preamble's own `%define` / `%global`
/// definitions in force where the tag stands (the shared
/// `collect_spec_macros_and_tags` machinery the Source0
/// reader uses), so a composite `Version: %{major}.%{minor}`
/// reads as the version it names and a later redefinition
/// does not re-expand it, as in RPM. Definitions and tags
/// past the first section header are not preamble facts and
/// never count; a guarded (`%if`) definition or tag that
/// could change the reading makes it unresolvable instead
/// of picking a branch. The last unguarded definition of a
/// macro before the tag wins, as in RPM. A value still
/// carrying a `%` after expansion — an undefined macro, a
/// cycle, a macro rpm evaluates — is no version: it yields
/// None, never the literal through rpmvercmp. A duplicated
/// or present-but-empty `Version:` is unresolvable the same
/// way, even when the duplicates spell the same raw value.
pub fn parse_spec_version(spec_text: &str) -> Option<String> {
    let lines = spec_preamble_lines(spec_text);
    let (_defs, tag_values) = collect_spec_macros_and_tags(&lines, MacroDuplicatePolicy::LastWins);
    let FrozenTag::Value(expanded) = frozen_spec_tag(&lines, &tag_values, "version") else {
        return None;
    };
    valid_version_charset(&expanded).then_some(expanded)
}

/// RPM's version/release charset: alphanumerics and
/// `. _ + ~ ^`. Anything else (`-`, `:`, `#`, a leftover
/// `%`, ...) is not a version or release, however spelled.
fn valid_version_charset(value: &str) -> bool {
    !value.is_empty()
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '+' | '~' | '^'))
}

/// One preamble tag as the frozen-tag machinery reads it.
enum FrozenTag {
    /// No unguarded or guarded tag line stands in the preamble.
    Absent,
    /// The frozen value: expanded where the tag stands, never
    /// against the final definitions.
    Value(String),
    /// A duplicated tag, a guarded tag, or a present-but-empty
    /// tag: which value RPM would take is not guessed here.
    /// Duplicates are ambiguous even when they spell the same
    /// raw value — identical macro spelling can expand
    /// differently after a redefinition between the tags, and
    /// rpmspec rejects a duplicated tag outright.
    Ambiguous,
}

fn frozen_spec_tag(
    lines: &[(&str, bool)],
    tag_values: &std::collections::HashMap<String, String>,
    macro_name: &str,
) -> FrozenTag {
    let tag = format!("{macro_name}:");
    let mut occurrences = lines
        .iter()
        .filter_map(|(line, guarded)| spec_tag_presence(line, &tag).map(|value| (*guarded, value)));
    // Exactly one unguarded, non-empty occurrence reads as a
    // value; no occurrence is absent, and a guarded,
    // present-but-empty, or duplicated tag is ambiguous.
    let raw = match (occurrences.next(), occurrences.next()) {
        (None, _) => return FrozenTag::Absent,
        (Some((false, Some(raw))), None) => raw,
        _ => return FrozenTag::Ambiguous,
    };
    match tag_values.get(macro_name) {
        Some(expanded) => FrozenTag::Value(expanded.clone()),
        // No frozen value: the tag spelling itself is the
        // reading. Every consumer validates it (version and
        // release charset, epoch digits, package name), so an
        // unexpandable macro or an invalid seed spelling
        // reads malformed there, never as a plausible value —
        // and a malformed release keeps its verbatim spelling
        // for the unchanged-literal-spelling tie.
        None => FrozenTag::Value(raw),
    }
}

/// One spec's EVR: the `Epoch:` / `Version:` / `Release:`
/// preamble tags, macro-expanded where each tag stands (the
/// same frozen-tag reading as [`parse_spec_version`]).
///
/// Semantics, stated once for every downgrade consumer:
/// an absent `Epoch:` is epoch 0; a present epoch that is
/// not a plain non-negative integer (empty or comment-only,
/// a macro that does not expand to digits, a guarded or
/// duplicate tag, an integer past `u64`) is malformed and
/// no ordering exists. The version must be present, not
/// empty, and in RPM's version charset; a duplicated tag
/// is unjudgeable even when the duplicates spell the same
/// raw value. The release decides only when epoch and
/// version tie: two concrete releases compare by
/// `rpmvercmp`; the same absence or the same literal
/// malformed spelling on both sides (an OBS build-counter
/// spelling such as `<CI_CNT>.<B_CNT>` carried unchanged)
/// ties equal, while a macro-carrying malformed spelling
/// never ties — the same raw spelling can expand to a
/// different release in each spec. A missing, empty,
/// malformed, or ambiguous release on one side only makes
/// the comparison unjudgeable, never a pass — except the
/// build-counter placeholder against a concrete release,
/// which ties: it is OBS-assigned at build time, not a
/// release value. When epoch or
/// version already decides, the release cannot change the
/// verdict and its shape is irrelevant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpecEvr {
    pub epoch: u64,
    pub version: String,
    pub release: SpecRelease,
}

/// The OBS build-counter release placeholder: the literal
/// spelling OBS replaces with its change/build counters when
/// it builds the package. It carries no release ordering.
pub const BUILD_COUNTER_RELEASE: &str = "<CI_CNT>.<B_CNT>";

/// The `Release:` of one spec, as read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SpecRelease {
    /// A concrete release in RPM's release charset.
    Concrete(String),
    /// No `Release:` tag stands in the preamble.
    Absent,
    /// A release spelling outside the charset (a build
    /// counter, a leftover macro), kept verbatim so an
    /// unchanged literal spelling ties equal; a
    /// macro-carrying spelling never ties.
    Malformed(String),
    /// A guarded, duplicate, or present-but-empty
    /// `Release:`: which spelling stands is not guessed.
    Ambiguous,
}

impl SpecEvr {
    /// RPM EVR ordering: epoch, then version by `rpmvercmp`,
    /// then release by `rpmvercmp`. `None` when epoch and
    /// version tie and the release comparison is
    /// unjudgeable: the deciding input was not read, so no
    /// ordering is claimed.
    pub fn compare(&self, other: &SpecEvr) -> Option<Ordering> {
        let decided = self
            .epoch
            .cmp(&other.epoch)
            .then_with(|| rpmvercmp(&self.version, &other.version));
        if decided != Ordering::Equal {
            return Some(decided);
        }
        match (&self.release, &other.release) {
            (SpecRelease::Concrete(release), SpecRelease::Concrete(other_release)) => {
                Some(rpmvercmp(release, other_release))
            }
            (SpecRelease::Absent, SpecRelease::Absent) => Some(Ordering::Equal),
            // Only a literal spelling ties: the same raw
            // spelling carrying a macro (`<CI_CNT>.%{r}`,
            // `%(...)`, a guarded macro) can expand to a
            // different release in each spec, so raw equality
            // proves nothing there.
            (SpecRelease::Malformed(release), SpecRelease::Malformed(other_release))
                if release == other_release && !release.contains('%') =>
            {
                Some(Ordering::Equal)
            }
            // The build-counter placeholder against a concrete
            // release ties: `<CI_CNT>.<B_CNT>` is not a release
            // value, it is the spelling OBS replaces with its
            // own counters at build time, so on an
            // epoch+version tie it proves no downgrade against
            // a concrete release on the other side (the normal
            // same-version resubmission where only one side
            // carries the placeholder). Any other malformed
            // spelling stays unjudgeable.
            (SpecRelease::Malformed(release), SpecRelease::Concrete(_))
            | (SpecRelease::Concrete(_), SpecRelease::Malformed(release))
                if release == BUILD_COUNTER_RELEASE =>
            {
                Some(Ordering::Equal)
            }
            _ => None,
        }
    }
}

impl std::fmt::Display for SpecEvr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.epoch > 0 {
            write!(f, "{}:", self.epoch)?;
        }
        write!(f, "{}", self.version)?;
        match &self.release {
            SpecRelease::Concrete(release) => write!(f, "-{release}"),
            // A literal all-`?` release escapes with one
            // extra `?`: `version-?` is the ambiguous
            // spelling, so Malformed("?") prints `version-??`
            // and Malformed("??") prints `version-???` — the
            // spellings stay injective and an override entry
            // recorded for one never authorizes the other.
            SpecRelease::Malformed(release)
                if !release.is_empty() && release.chars().all(|c| c == '?') =>
            {
                write!(f, "-{release}?")
            }
            SpecRelease::Malformed(release) => write!(f, "-{release}"),
            SpecRelease::Absent => Ok(()),
            SpecRelease::Ambiguous => write!(f, "-?"),
        }
    }
}

/// Why a spec carries no judgeable EVR. Every variant is
/// fail-closed: the caller reads Unknown, never a pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpecEvrError {
    MissingVersion,
    MalformedVersion,
    MalformedEpoch,
}

impl std::fmt::Display for SpecEvrError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            SpecEvrError::MissingVersion => "the spec carries no Version:",
            SpecEvrError::MalformedVersion => {
                "the spec Version: is malformed, guarded, duplicated, or does not expand to a version"
            }
            SpecEvrError::MalformedEpoch => {
                "the spec Epoch: is malformed, guarded, duplicated, or does not expand to a plain integer"
            }
        })
    }
}

impl std::error::Error for SpecEvrError {}

/// The EVR of one spec text, or why none can be judged.
/// See [`SpecEvr`] for the stated semantics.
pub fn parse_spec_evr(spec_text: &str) -> Result<SpecEvr, SpecEvrError> {
    let lines = spec_preamble_lines(spec_text);
    let (_defs, tag_values) = collect_spec_macros_and_tags(&lines, MacroDuplicatePolicy::LastWins);
    let epoch = match frozen_spec_tag(&lines, &tag_values, "epoch") {
        FrozenTag::Absent => 0,
        FrozenTag::Value(value)
            if !value.is_empty() && value.chars().all(|c| c.is_ascii_digit()) =>
        {
            value
                .parse::<u64>()
                .map_err(|_| SpecEvrError::MalformedEpoch)?
        }
        FrozenTag::Value(_) | FrozenTag::Ambiguous => {
            return Err(SpecEvrError::MalformedEpoch);
        }
    };
    let version = match frozen_spec_tag(&lines, &tag_values, "version") {
        FrozenTag::Absent => return Err(SpecEvrError::MissingVersion),
        FrozenTag::Value(value) if valid_version_charset(&value) => value,
        FrozenTag::Value(_) | FrozenTag::Ambiguous => {
            return Err(SpecEvrError::MalformedVersion);
        }
    };
    let release = match frozen_spec_tag(&lines, &tag_values, "release") {
        FrozenTag::Value(value) if valid_version_charset(&value) => SpecRelease::Concrete(value),
        FrozenTag::Value(value) => SpecRelease::Malformed(value),
        FrozenTag::Absent => SpecRelease::Absent,
        FrozenTag::Ambiguous => SpecRelease::Ambiguous,
    };
    Ok(SpecEvr {
        epoch,
        version,
        release,
    })
}

/// The `Name:` of one spec text, macro-expanded where the
/// tag stands, or `None` when absent, present-but-empty,
/// guarded, duplicated, or not a plain package name. The
/// spec-identity readers match a renamed spec against the
/// base spec carrying the same name, and read `None` as an
/// identity they cannot establish.
pub fn parse_spec_name(spec_text: &str) -> Option<String> {
    let lines = spec_preamble_lines(spec_text);
    let (_defs, tag_values) = collect_spec_macros_and_tags(&lines, MacroDuplicatePolicy::LastWins);
    let FrozenTag::Value(name) = frozen_spec_tag(&lines, &tag_values, "name") else {
        return None;
    };
    (!name.is_empty()
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '+')))
    .then_some(name)
}

/// Parse an RFC 3339 timestamp (`2021-03-04T05:06:07Z`, with an
/// optional fractional second and a `Z` or numeric `±HH:MM` offset)
/// into epoch seconds. Returns None for anything that is not a valid
/// timestamp — the caller treats an unparsable date as "no date",
/// never as 0.
///
/// time is more lenient than the hand-rolled parser it replaces
/// (a space in place of `T`, second 60 read as 59 at 23:59:60 UTC on
/// the last day of any month); GitHub emits canonical timestamps, so
/// neither leniency can change a verdict.
pub fn parse_rfc3339_to_epoch(value: &str) -> Option<i64> {
    // time's parser; `unix_timestamp()` truncates a fractional second at
    // second precision, as the hand-rolled parser did.
    time::OffsetDateTime::parse(value, &time::format_description::well_known::Rfc3339)
        .ok()
        .map(|dt| dt.unix_timestamp())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spec_evr_spelling_escapes_literal_qmark_release() {
        // `1.0-?` is the ambiguous spelling; a literal
        // all-`?` release prints with one extra `?`, so the
        // spellings never collide.
        let evr = |release: &str| {
            parse_spec_evr(&format!("Name: foo\nVersion: 1.0\nRelease: {release}\n"))
                .unwrap()
                .to_string()
        };
        assert_eq!(evr("?"), "1.0-??");
        assert_eq!(evr("??"), "1.0-???");
        let ambiguous = parse_spec_evr("Name: foo\nVersion: 1.0\nRelease: 1\nRelease: 2\n")
            .unwrap()
            .to_string();
        assert_eq!(ambiguous, "1.0-?");
    }

    #[test]
    fn strip_ascii_case_prefix_matches_head_only() {
        assert_eq!(
            strip_ascii_case_prefix("VERSION: 1.0", "version:"),
            Some(" 1.0")
        );
        assert_eq!(
            strip_ascii_case_prefix("Version:1.0", "version:"),
            Some("1.0")
        );
        assert_eq!(strip_ascii_case_prefix("Versions: 1.0", "version:"), None);
        assert_eq!(strip_ascii_case_prefix("ver", "version:"), None);
        // A multi-byte head cannot match an ASCII prefix and
        // must not panic on the boundary.
        assert_eq!(
            strip_ascii_case_prefix("\u{e9}version: 1.0", "version:"),
            None
        );
        // Uppercase section/directive spellings match too.
        assert_eq!(spec_section_header("%CHANGELOG"), Some(true));
        assert_eq!(spec_section_header("%Description"), Some(false));
        let lines = spec_preamble_lines("%IF 1\nVersion: 1.0\n%ENDIF\nRelease: 1\n");
        assert_eq!(
            lines
                .iter()
                .map(|(_, guarded)| *guarded)
                .collect::<Vec<_>>(),
            vec![false, true, true, false]
        );
    }

    #[test]
    fn glued_if_expression_guards_the_preamble() {
        // `%if0%{?fedora}` glues the expression to the
        // keyword: the lines it covers are guarded, exactly
        // as under the spaced spelling, and `%else` /
        // a glued `%elif0...` branch stays guarded too.
        for spec in [
            "%if0%{?fedora}\nVersion: 2.0\n%else\nVersion: 1.0\n%endif\nRelease: 1\n",
            "%IF0%{?fedora}\nVersion: 2.0\n%ELIF0%{?suse}\nVersion: 3.0\n%ELSE\nVersion: 1.0\n%ENDIF\nRelease: 1\n",
            "%if0\nVersion: 2.0\n%endif\nRelease: 1\n",
            "%if1%{?fedora}\nVersion: 2.0\n%endif\nRelease: 1\n",
        ] {
            let lines = spec_preamble_lines(spec);
            assert!(
                lines[1..lines.len() - 1]
                    .iter()
                    .all(|(_, guarded)| *guarded),
                "glued guard must cover its branch: {spec:?} -> {lines:?}"
            );
            assert!(!lines[lines.len() - 1].1, "release after endif: {spec:?}");
        }
        // Nested glued guards need both endifs.
        let lines = spec_preamble_lines(
            "%if0%{?a}\n%if 1\nVersion: 2.0\n%endif\nVersion: 3.0\n%endif\nRelease: 1\n",
        );
        assert_eq!(
            lines
                .iter()
                .map(|(_, guarded)| *guarded)
                .collect::<Vec<_>>(),
            vec![false, true, true, true, true, true, false]
        );
        // A longer macro name is an invocation, not a guard.
        let lines = spec_preamble_lines("%iffoo\nVersion: 1.0\n");
        assert_eq!(
            lines
                .iter()
                .map(|(_, guarded)| *guarded)
                .collect::<Vec<_>>(),
            vec![false, false]
        );
        // The version reader refuses a branch pick under a
        // glued guard, spaced or not.
        assert_eq!(
            parse_spec_version("%if0%{?fedora}\nVersion: 2.0\n%else\nVersion: 1.0\n%endif\n"),
            None
        );
        assert_eq!(
            parse_spec_version(
                "%define major 1\n%if0%{?fedora}\n%define major 2\n%endif\nVersion: %{major}.0\n"
            ),
            None
        );
    }

    #[test]
    fn spec_bcond_lines_match_keyword_prefix() {
        assert_eq!(
            spec_bcond("%bcond_with dist"),
            Some(("dist".to_string(), true))
        );
        assert_eq!(
            spec_bcond("  %BCOND_WITHOUT dist"),
            Some(("dist".to_string(), false))
        );
        // A glued spelling is a macro invocation, not a bcond,
        // and the override line is not a bcond either.
        assert_eq!(spec_bcond("%bcond_withdist"), None);
        assert_eq!(spec_bcond("%bcond_withoutdist"), None);
        assert_eq!(spec_bcond("%bcond_override_default dist"), None);
        assert_eq!(
            spec_bcond_override("%bcond_override_default dist"),
            Some("dist".to_string())
        );
        assert_eq!(spec_bcond_override("%bcond_override_defaultdist"), None);
        assert_eq!(spec_bcond("%bcond_with"), None);
    }

    #[test]
    fn spec_keyword_bare_end_of_line_matches_but_glued_does_not() {
        // Every keyword reader shares this boundary. A bare
        // keyword at the end of the line matches with an empty
        // rest (present, but no following name); a glued
        // spelling is a macro invocation and does not match.
        // The name readers return `None` for both, so the
        // distinction is pinned here, at the shared layer.
        for keyword in [
            "%define",
            "%global",
            "%undefine",
            "%bcond_with",
            "%bcond_without",
            "%bcond_override_default",
        ] {
            assert_eq!(strip_spec_keyword(keyword, keyword), Some(""), "{keyword}");
            assert_eq!(
                strip_spec_keyword(&format!("{keyword} name"), keyword),
                Some(" name"),
                "{keyword}"
            );
            assert_eq!(
                strip_spec_keyword(&format!("{keyword}name"), keyword),
                None,
                "{keyword}"
            );
            assert_eq!(spec_keyword_name(keyword, keyword), None, "{keyword}");
            assert_eq!(
                spec_keyword_name(&format!("{keyword}name"), keyword),
                None,
                "{keyword}"
            );
        }
        // The named readers agree: neither spelling defines,
        // undefines, or bconds anything.
        assert_eq!(spec_macro_definition_parts("%define"), None);
        assert_eq!(spec_macro_definition_parts("%defineversion"), None);
        assert_eq!(spec_macro_definition_parts("%global"), None);
        assert_eq!(spec_macro_undefinition("%undefine"), None);
        assert_eq!(spec_macro_undefinition("%undefineversion"), None);
        assert_eq!(spec_bcond("%bcond_without"), None);
        assert_eq!(spec_bcond_override("%bcond_override_default"), None);
    }

    #[test]
    fn versions_equal_ignores_trailing_zero_segments() {
        // One release, two spellings: RPM order ranks 2.0.0
        // after 2.0, but agreement checks must not read them
        // as different releases.
        assert!(versions_equal("2.0", "2.0.0"));
        assert!(versions_equal("2", "2.0.0"));
        assert!(versions_equal("1!2.0", "1:2.0.0"));
        assert!(versions_equal("1.0a", "1.0.a"));
        assert!(!versions_equal("2.0", "2.0.1"));
        assert!(!versions_equal("2.0", "2.1"));
        assert!(!versions_equal("1:2.0", "2.0"));
        assert!(!versions_equal("2.0~rc1", "2.0rc1"));
        // A tag prefix names the same release on either side.
        assert!(versions_equal("v2.0", "2.0"));
        assert!(versions_equal("2.0", "V2.0.0"));
        assert!(versions_equal("1:v2.0", "1:2.0"));
        // An empty spelling is not the zero release, and a
        // zero release still equals its trailing-zero form.
        assert!(!versions_equal("", "0"));
        assert!(!versions_equal("-", "0.0"));
        assert!(versions_equal("0", "0.0"));
        assert!(versions_equal("", ""));
    }

    #[test]
    fn dependency_bound_overlap_compares_epoch_and_named_releases() {
        use Ordering::*;
        // Epoch always compares, absent reading as 0 on both
        // sides, before the version (librpm rpmverOverlap):
        // a positive provider epoch is not ignored by an
        // epoch-less bound, so `3:2.0-1` does not satisfy
        // `<= 2.0` and `1:2.0-1` does not satisfy `< 3.0`.
        // These replace the old named-components-only pins
        // (`3:2.0-1` = `2.0`, `5:1.0-1` = `1.0-1`), which
        // granted wrong dependency/Obsoletes credit.
        assert_eq!(compare_dependency_evr("3:2.0-1", "2.0"), Some(Greater));
        assert_eq!(compare_dependency_evr("1:2.0-1", "3.0"), Some(Greater));
        assert_eq!(compare_dependency_evr("5:1.0-1", "1.0-1"), Some(Greater));
        assert_eq!(compare_dependency_evr("0:2.0-1", "2.0"), Some(Equal));
        assert_eq!(compare_dependency_evr("2.0-1", "1:2.0"), Some(Less));
        assert_eq!(compare_dependency_evr("2.1-1", "2.0"), Some(Greater));
        assert_eq!(compare_dependency_evr("2:1.0-5", "2:1.0"), Some(Equal));
        assert_eq!(compare_dependency_evr("3:1.0-1", "2:1.0"), Some(Greater));
        assert_eq!(compare_dependency_evr("1.0-1", "0:1.0"), Some(Equal));
        assert_eq!(compare_dependency_evr("1:1.0-1", "0:1.0"), Some(Greater));
        // Release compares only when both sides name it; an
        // omission on either side overlaps (equal at that
        // component), so a provider `2.0` satisfies
        // `= 2.0-1` just as `2.0-1` satisfies `= 2.0`.
        assert_eq!(compare_dependency_evr("2.0-1", "2.0"), Some(Equal));
        assert_eq!(compare_dependency_evr("2.0", "2.0-1"), Some(Equal));
        assert_eq!(compare_dependency_evr("2:1.0", "2:1.0-5"), Some(Equal));
        // Two named releases still order.
        assert_eq!(compare_dependency_evr("1.0-2", "1.0-1"), Some(Greater));
        assert_eq!(compare_dependency_evr("1.0-1", "1.0-2"), Some(Less));
        assert_eq!(compare_dependency_evr("1.0-1", "1.0-1"), Some(Equal));
        // Malformed spellings cover nothing.
        for (evr, bound) in [
            ("1.0-1", ""),
            ("1.0-1", "foo:1.0"),
            ("1.0-1", ":1.0"),
            ("1.0-1", "-1"),
            ("1.0-1", "1.0)"),
            ("", "1.0"),
            ("foo:1.0-1", "1.0"),
            // Empty release, a dash in the version, a second
            // dash, degenerate versions and an epoch that
            // overflows u64 are malformed, never saturated
            // or split into a covering bound.
            ("2.0-1", "3.0-"),
            ("1.0-1", "1.0-1-2"),
            ("1.0-1", "1.0--1"),
            ("1.0-1", "."),
            ("1.0-1", "~"),
            ("1.0-1", "^"),
            ("1.0-1", "..."),
            ("1.0-1", ".1"),
            ("1.0-1", "99999999999999999999999:1.0"),
            ("3.0-", "3.0"),
            ("1.0-1-2", "1.0"),
        ] {
            assert_eq!(
                compare_dependency_evr(evr, bound),
                None,
                "{evr:?} vs {bound:?}"
            );
        }
    }

    #[test]
    fn evr_version_bumped_compares_epoch_and_version_only() {
        // A version update: epoch or version greater.
        // Release-only movement is a rebuild, not a version
        // update; malformed either side proves no bump.
        for (previous, candidate, bumped) in [
            ("1.9-1", "2.0-1", true),
            ("1.9-1", "1.9-2", false),
            ("1.9-1", "1.9-1", false),
            ("2.0-1", "1.9-9", false),
            ("2.0-1", "1:1.0-1", true),
            ("1:2.0-1", "2.0-1", false),
            ("2.0~rc1-1", "2.0-1", true),
            ("1.9-1", "2.0-", false),
            ("1.9-", "2.0-1", false),
            ("1.9-1", "99999999999999999999999:2.0-1", false),
        ] {
            assert_eq!(
                evr_version_bumped(previous, candidate),
                bumped,
                "{previous} -> {candidate}"
            );
        }
    }

    #[test]
    fn epoch_wins() {
        assert_eq!(compare_evr("2:1.0", "1:9.9"), Ordering::Greater);
        assert_eq!(compare_evr("1:1.0", "1.0"), Ordering::Greater);
        assert_eq!(compare_evr("1.0", "1:1.0"), Ordering::Less);
    }

    #[test]
    fn pep440_epoch_orders_like_rpm_epoch() {
        // The PyPI collector preserves the PEP 440 spelling
        // `epoch!version`; comparison normalizes the separator,
        // so an epoch increment is not read as epoch zero.
        assert_eq!(compare_evr("1!1.0", "2.0"), Ordering::Greater);
        assert_eq!(compare_evr("1!1.0", "1:1.0"), Ordering::Equal);
        assert_eq!(compare_evr("2!0.1", "1!9.9"), Ordering::Greater);
        assert!(is_newer("1!1.0", "2.0"));
        // A non-numeric `!` prefix is not an epoch, same rule
        // as the colon spelling.
        assert_eq!(compare_evr("foo!1.0", "1.0"), Ordering::Less);
        // Candidate ordering agrees: epoch first, separator
        // spellings of one version equal, no release split.
        assert_eq!(compare_versions("1!1.0", "2.0"), Ordering::Greater);
        assert_eq!(compare_versions("1!1.0", "1:1.0"), Ordering::Equal);
        assert_eq!(compare_versions("1!1.0", "1.1.0"), Ordering::Greater);
        assert_eq!(compare_versions("0!1.0", "1.0"), Ordering::Equal);
        assert_eq!(compare_versions("1-0", "1_0"), Ordering::Equal);
    }

    #[test]
    fn version_then_release() {
        assert_eq!(compare_evr("1.0-1", "1.0-2"), Ordering::Less);
        assert_eq!(compare_evr("1.0-2", "1.0-1"), Ordering::Greater);
        assert_eq!(compare_evr("1.0-1", "1.1-1"), Ordering::Less);
        assert_eq!(compare_evr("1.0-1", "1.0-1"), Ordering::Equal);
    }

    #[test]
    fn landed_at_or_past_cases() {
        assert!(landed_at_or_past("1.0", "1.0"));
        assert!(landed_at_or_past("1.0", "0.9"));
        assert!(landed_at_or_past("1:0.9", "2.0"));
        assert!(landed_at_or_past("1.0-2", "1.0-1"));
        assert!(!landed_at_or_past("0.9", "1.0"));
        assert!(!landed_at_or_past("1.0~rc1", "1.0"));
    }

    #[test]
    fn is_newer_cases() {
        assert!(is_newer("2.0", "1.9"));
        assert!(is_newer("1.10", "1.9"));
        assert!(!is_newer("1.0~rc1", "1.0"));
        assert!(!is_newer("1.0", "1.0"));
    }

    #[test]
    fn prerelease_shaped_candidate_orders_below_stable() {
        assert!(is_newer("2.0", "2.0-rc1"));
        assert!(!is_newer("2.0-rc1", "2.0"));
        assert!(landed_at_or_past("2.0", "2.0-rc1"));
        assert!(!landed_at_or_past("2.0-rc1", "2.0"));
        assert!(is_newer("2.0", "2.0rc1"));
        assert!(!is_newer("2.0canary1", "2.0"));
        assert!(is_newer("2.0.1-rc1", "2.0"));
        assert!(is_newer("2.0-rc2", "2.0-rc1"));
        // A prerelease behind a stable suffix still orders
        // below that stable spelling.
        assert!(landed_at_or_past("1.0-lts", "1.0-lts-rc1"));
        assert!(!is_newer("1.0-lts-rc1", "1.0-lts"));
        assert!(!is_newer("1.0-release-candidate", "1.0-release"));
        assert!(!is_newer("1.0-patch1rc1", "1.0-patch1"));
        // Trailing-zero base spellings are the same base.
        assert!(is_newer("2.0", "2.0.0-rc1"));
        assert!(!is_newer("2.0.0-rc1", "2.0"));
        assert!(!is_newer("1.0-patch1a1", "1.0-patch1"));
        assert!(!is_newer("1.0-lts.a1", "1.0-lts"));
        assert!(!is_newer("1.0-lts-rc1+build", "1.0-lts"));
        assert!(!is_newer("1.0-patch1rc1+build", "1.0-patch1"));
        assert!(is_newer("2.0-lts", "2.0.0-lts-rc1"));
        assert!(!is_newer("2.0.0-lts-rc1", "2.0-lts"));
        assert!(!is_newer("2.0.0-lts1-rc1", "2.0-lts1"));
        assert!(!is_newer("2.0.0-LTS-rc1", "2.0-lts"));
        assert!(!is_newer("2.0.0-lts-stable-rc1", "2.0-lts-stable"));
        // Stripped heads compare first: a prerelease of
        // the same release never outranks a stable-tail
        // spelling of it, however the trailing-zero head
        // is spelled, and the order stays transitive
        // (rc < plain < patch). A higher head still wins
        // over a stable tail on a lower release.
        assert!(!is_newer("1.0.0-rc1", "1.0-patch1"));
        assert!(is_newer("1.0-patch1", "1.0.0-rc1"));
        assert!(landed_at_or_past("1.0-patch1", "1.0.0-rc1"));
        assert!(!landed_at_or_past("1.0.0-rc1", "1.0-patch1"));
        assert!(!is_newer("1.0.0-rc1", "1.0"));
        assert!(is_newer("1.0-patch1", "1.0"));
        assert!(!is_newer("1.0.0-rc1", "1.0-sp1"));
        assert!(!is_newer("1.0.0-rc1", "1.0-lts"));
        assert!(is_newer("2.0.0-rc1", "1.0-patch1"));
        // Stable-only and mixed paths share head/tail
        // ordering: no cycle through trailing zeroes.
        assert!(is_newer("1.0-lts-rc1", "1.0.0"));
        assert!(is_newer("1.0-lts", "1.0-lts-rc1"));
        assert!(is_newer("1.0-lts", "1.0.0"));
        assert!(!is_newer("1.0.0", "1.0-lts"));
        // Letter/snapshot heads order the same against
        // either trailing-zero spelling.
        assert!(is_newer("1.0a", "1.0"));
        assert!(is_newer("1.0a", "1.0.0"));
        assert!(is_newer("1.0^git1", "1.0"));
        assert!(is_newer("1.0^git1", "1.0.0"));
        assert!(is_newer("1.0.a", "1.0"));
        assert!(is_newer("1.0.a", "1.0.0"));
        assert!(is_newer("1.0.m", "1.0.0"));
        assert!(!is_newer("1.0-patch1", "2.0.0-rc1"));
        // Stable tails use the same normalized ordering as
        // heads: all three pairs among sp1, sp1.0 and
        // sp1.final agree (zero-folded equality must not
        // cycle against the alpha segment).
        assert!(!is_newer("1.0-sp1", "1.0-sp1.0"));
        assert!(!is_newer("1.0-sp1.0", "1.0-sp1"));
        assert!(landed_at_or_past("1.0-sp1", "1.0-sp1.0"));
        assert!(landed_at_or_past("1.0-sp1.0", "1.0-sp1"));
        assert!(is_newer("1.0-sp1.final", "1.0-sp1"));
        assert!(is_newer("1.0-sp1.final", "1.0-sp1.0"));
        assert!(!is_newer("1.0-sp1", "1.0-sp1.final"));
        assert!(!is_newer("1.0-sp1.0", "1.0-sp1.final"));
        // A numeric hyphen component is a release, separate
        // from the version: 1.0-1 is not 1.0.1.
        assert!(!landed_at_or_past("1.0-1", "1.0.1"));
        assert!(!is_newer("1.0-1", "1.0.1"));
        assert!(is_newer("1.0.1", "1.0-1"));
        assert!(is_newer("1.0-2", "1.0-1"));
        assert!(landed_at_or_past("1.0-1", "1.0-1"));
        // An attached prerelease marker before a numeric
        // release still orders below stable.
        assert!(!is_newer("1.0rc1-1", "1.0"));
        assert!(is_newer("1.0", "1.0rc1-1"));
        assert!(landed_at_or_past("1.0", "1.0rc1-1"));
        assert!(!landed_at_or_past("1.0rc1-1", "1.0"));
        // Hyphen segments judge left to right: the first
        // prerelease-shaped segment decides, so an
        // unknown segment before a marker still orders
        // below stable, and one behind a stable or
        // numeric segment below that spelling.
        for spelling in ["1.0-foo-rc1", "1.0-ubuntu-rc1", "1.0-foo-a1", "1.0-foo1rc1"] {
            assert!(!is_newer(spelling, "1.0"), "{spelling}");
            assert!(is_newer("1.0", spelling), "{spelling}");
        }
        assert!(!is_newer("1.0-lts-foo", "1.0-lts"));
        assert!(is_newer("1.0-lts", "1.0-lts-foo"));
        assert!(!is_newer("1.0-1-foo", "1.0-1"));
        assert!(!is_newer("1.0-patch-foo", "1.0-patch"));
        // Same-update equality is candidate equality.
        assert!(same_candidate("1.0", "1.0.0"));
        assert!(same_candidate("1.0-sp1", "1.0-sp1.0"));
        assert!(!same_candidate("1.0-1", "1.0.1"));
        assert!(!same_candidate("1.0", "1.0-rc1"));
    }

    #[test]
    fn empty_versions() {
        assert!(!is_newer("", "1.0"));
        // A real version is newer than an absent (empty) one.
        assert!(is_newer("1.0", ""));
    }

    #[test]
    fn huge_epoch_saturates_to_max() {
        // A 21-digit epoch overflows u64: it saturates to MAX (sorts
        // above every real epoch).
        assert_eq!(
            compare_evr("99999999999999999999999:1.0", "1:9.9"),
            Ordering::Greater
        );
        assert_eq!(
            compare_evr("99999999999999999999999:1.0", "18446744073709551615:1.0"),
            Ordering::Equal
        );
    }

    #[test]
    fn non_numeric_colon_prefix_stays_in_version() {
        // A `:` prefix that is not a numeric epoch is not an epoch at
        // all: the whole string stays the version (RPM's rule). The
        // crate's `compare_evr` parses it as epoch 0 with version
        // "1.0", which would read Equal here.
        assert_eq!(compare_evr("foo:1.0", "1.0"), Ordering::Less);
        assert_eq!(compare_evr("1.0", "foo:1.0"), Ordering::Greater);
        assert_eq!(compare_evr("foo:1.0", "foo:1.0"), Ordering::Equal);
    }

    #[test]
    fn trailing_dash_release_is_empty() {
        // "1.0-" is version "1.0" with an empty release, which compares
        // equal to no release. The crate's `compare_evr` treats a
        // present-but-empty release as newer than no release.
        assert_eq!(compare_evr("1.0-", "1.0"), Ordering::Equal);
        assert_eq!(compare_evr("1.0-", "1.0-"), Ordering::Equal);
        assert_eq!(compare_evr("1.0-", "1.0-1"), Ordering::Less);
    }

    #[test]
    fn multi_dash_release_splits_on_last_dash() {
        // The release is after the LAST `-`: "1.0-2-1" is version
        // "1.0-2", release "1".
        assert_eq!(compare_evr("1.0-2-1", "1.0-1-9"), Ordering::Greater);
        assert_eq!(compare_evr("1.0-1-2", "1.0-1-1"), Ordering::Greater);
        assert_eq!(compare_evr("1.0-1", "1.0-1"), Ordering::Equal);
    }

    #[test]
    fn rfc3339_zulu_parses_to_epoch() {
        assert_eq!(
            parse_rfc3339_to_epoch("2021-03-04T05:06:07Z"),
            Some(1_614_834_367)
        );
        assert_eq!(parse_rfc3339_to_epoch("1970-01-01T00:00:00Z"), Some(0));
    }

    #[test]
    fn rfc3339_numeric_offset_normalizes_to_utc() {
        // 07:06:07 at +02:00 is 05:06:07 UTC.
        assert_eq!(
            parse_rfc3339_to_epoch("2021-03-04T07:06:07+02:00"),
            Some(1_614_834_367)
        );
        assert_eq!(
            parse_rfc3339_to_epoch("2021-03-04T03:06:07-02:00"),
            Some(1_614_834_367)
        );
    }

    #[test]
    fn rfc3339_fractional_seconds_truncate() {
        assert_eq!(
            parse_rfc3339_to_epoch("2021-03-04T05:06:07.123Z"),
            Some(1_614_834_367)
        );
    }

    #[test]
    fn rfc3339_invalid_is_none() {
        assert_eq!(parse_rfc3339_to_epoch(""), None);
        assert_eq!(parse_rfc3339_to_epoch("not a date"), None);
        assert_eq!(parse_rfc3339_to_epoch("2021-13-01T00:00:00Z"), None);
        assert_eq!(parse_rfc3339_to_epoch("2021-02-30T00:00:00Z"), None);
        assert_eq!(parse_rfc3339_to_epoch("2021-03-04T05:06:07"), None);
        assert_eq!(parse_rfc3339_to_epoch("2021-03-04T25:06:07Z"), None);
    }

    #[test]
    fn spec_version_line_reads_first_token() {
        assert_eq!(
            spec_version_line("Version:        1.1").as_deref(),
            Some("1.1")
        );
        assert_eq!(spec_version_line("  Version: 1.1").as_deref(), Some("1.1"));
        assert_eq!(spec_version_line("Version:").as_deref(), None);
        assert_eq!(spec_version_line("Name: foo").as_deref(), None);
    }

    #[test]
    fn spec_version_line_strips_trailing_comment() {
        // A commented `Version:` reads as the bare version, never
        // as newer than the same uncommented one through
        // rpmvercmp: the trailing comment is stripped.
        assert_eq!(
            spec_version_line("Version:        1.1 # comment").as_deref(),
            Some("1.1")
        );
    }

    #[test]
    fn spec_version_line_returns_macro_reference_as_is() {
        // A macro reference is not a version on its own; the
        // caller resolves it (Factory) or ignores it (review queue).
        assert_eq!(
            spec_version_line("Version: %{version}").as_deref(),
            Some("%{version}")
        );
        assert!(is_version_macro_reference("%{version}"));
        assert!(is_version_macro_reference("%version"));
        assert!(!is_version_macro_reference("1.1"));
        assert!(!is_version_macro_reference("1.1%{?dist}"));
    }

    #[test]
    fn spec_version_macro_value_reads_define() {
        assert_eq!(
            spec_version_macro_value("%define version 1.2").as_deref(),
            Some("1.2")
        );
        assert_eq!(
            spec_version_macro_value("%global version 1.2 # comment").as_deref(),
            Some("1.2")
        );
        assert_eq!(
            spec_version_macro_value("  %define   version   1.2").as_deref(),
            Some("1.2")
        );
        assert_eq!(
            spec_version_macro_value("%DEFINE Version 1.2").as_deref(),
            Some("1.2")
        );
    }

    #[test]
    fn spec_version_macro_expansion_is_bounded() {
        // Repeated macro references multiply: each level
        // names the previous eight times, so `%{l4}` would
        // expand to 8^4 copies of a 64-byte value. Past the
        // expansion budget the value
        // stays unresolved and reads as no version, instead
        // of allocating the product.
        let leaf = "1".repeat(64);
        let spec = format!(
            "%define l0 {leaf}\n%define l1 %{{l0}}%{{l0}}%{{l0}}%{{l0}}%{{l0}}%{{l0}}%{{l0}}%{{l0}}\n%define l2 %{{l1}}%{{l1}}%{{l1}}%{{l1}}%{{l1}}%{{l1}}%{{l1}}%{{l1}}\n%define l3 %{{l2}}%{{l2}}%{{l2}}%{{l2}}%{{l2}}%{{l2}}%{{l2}}%{{l2}}\n%define l4 %{{l3}}%{{l3}}%{{l3}}%{{l3}}%{{l3}}%{{l3}}%{{l3}}%{{l3}}\nName: foo\nVersion: %{{l4}}\n"
        );
        assert_eq!(parse_spec_version(&spec), None);
    }

    #[test]
    fn spec_version_macro_expansion_work_is_bounded() {
        // A doubling chain ending in an empty macro expands
        // exponentially many empty leaves: the output budget
        // never trips, so the work budget is what keeps the
        // expansion from hanging. Over it, the value stays
        // unresolved and reads as no version.
        let mut spec = String::from("%define a31 %{nil}\n");
        for level in (0..31).rev() {
            spec.push_str(&format!(
                "%define a{level} %{{a{}}}%{{a{}}}\n",
                level + 1,
                level + 1
            ));
        }
        spec.push_str("Name: foo\nVersion: 1.0%{a0}\n");
        assert_eq!(parse_spec_version(&spec), None);
    }

    #[test]
    fn expand_spec_macros_bounded_returns_unresolved_past_the_budget() {
        // The budget is checked before the buffer grows: an
        // expansion that fits exactly expands, one byte past
        // it returns the input unresolved, and growth through
        // a nested macro is bounded the same way.
        let mut defs = std::collections::HashMap::new();
        defs.insert("a".to_string(), Some("12345678".to_string()));
        defs.insert("b".to_string(), Some("%{a}%{a}".to_string()));
        assert_eq!(
            expand_spec_macros_bounded("%{a}", &defs, false, 8),
            "12345678"
        );
        assert_eq!(expand_spec_macros_bounded("%{a}", &defs, false, 7), "%{a}");
        assert_eq!(
            expand_spec_macros_bounded("%{b}", &defs, false, 16),
            "1234567812345678"
        );
        assert_eq!(expand_spec_macros_bounded("%{b}", &defs, false, 15), "%{b}");
        // A literal past the budget is returned as written,
        // never truncated into a plausible value.
        assert_eq!(
            expand_spec_macros_bounded("123456789", &defs, false, 8),
            "123456789"
        );
    }

    #[test]
    fn expand_spec_macros_unclosed_brace_stays_literal() {
        // No closing brace: the opener stays literal, and a
        // plain macro or `%%` escape after it still reads as
        // written instead of the rest being copied blindly.
        let mut defs = std::collections::HashMap::new();
        defs.insert("a".to_string(), Some("1".to_string()));
        assert_eq!(
            expand_spec_macros_bounded("%{unclosed %a", &defs, false, 1024),
            "%{unclosed 1"
        );
        assert_eq!(
            expand_spec_macros_bounded("%{unclosed %%{a}", &defs, false, 1024),
            "%{unclosed %{a}"
        );
        assert_eq!(
            expand_spec_macros_bounded("%{a} %{unclosed %{a", &defs, false, 1024),
            "1 %{unclosed %{a"
        );
        // A later opener can match when an earlier one does
        // not: the unclosed opener stays literal and the
        // closed one still expands.
        assert_eq!(
            expand_spec_macros_bounded("%{unclosed %{a}", &defs, false, 1024),
            "%{unclosed 1"
        );
    }

    #[test]
    fn expand_spec_macros_scanning_work_is_bounded() {
        // Repeated unclosed openers: each one searching the
        // whole remaining suffix for a closing brace is
        // quadratic in the input, and the output budget does
        // not bound that scanning; the brace matching is
        // computed once. Repeated references
        // to a definition rpm evaluates are the same shape:
        // the evaluable check scans the definition once, not
        // once per reference.
        let mut defs = std::collections::HashMap::new();
        defs.insert("a".to_string(), Some(format!("{}%(", "x".repeat(400_000))));
        let unclosed = "%{".repeat(400_000);
        assert_eq!(
            expand_spec_macros_bounded(&unclosed, &defs, false, unclosed.len()),
            unclosed
        );
        let references = "%{a}".repeat(40_000);
        assert_eq!(
            expand_spec_macros_bounded(&references, &defs, false, references.len()),
            references
        );
        // The conditional bare form reads the same cached
        // verdict, not a fresh scan per reference.
        let conditional = "%{?a}".repeat(40_000);
        assert_eq!(
            expand_spec_macros_bounded(&conditional, &defs, false, conditional.len()),
            conditional
        );
        // Repeated unclosed openers inside the work budget:
        // searching the suffix from each opener is quadratic
        // in the input, and an unclosed opener charges no
        // macro use. The brace matching is one pass.
        let unclosed = "%{".repeat(60_000);
        assert_eq!(
            expand_spec_macros_bounded(&unclosed, &defs, false, unclosed.len()),
            unclosed
        );
    }

    #[test]
    fn spec_version_macro_value_rejects_non_version_macros() {
        assert_eq!(
            spec_version_macro_value("%define foo_version 1").as_deref(),
            None
        );
        assert_eq!(
            spec_version_macro_value("%defineversion 1").as_deref(),
            None
        );
        assert_eq!(spec_version_macro_value("%define version").as_deref(), None);
        assert_eq!(spec_version_macro_value("Version: 1.1").as_deref(), None);
        // ...but a bare `%define version` still defines the macro.
        assert!(is_spec_version_macro("%define version"));
        assert!(!is_spec_version_macro("%define foo_version 1"));
    }

    #[test]
    fn spec_tag_macro_non_ascii_comment_does_not_panic() {
        // The `é` straddles byte 8, the `summary:` prefix
        // length: a preamble comment is not a tag line, and
        // reading it must not panic.
        assert_eq!(spec_tag_macro("# abcdeé comment"), None);
        // The summary seed still reads, case and non-ASCII
        // value preserved.
        assert_eq!(
            spec_tag_macro("Summary: Café Tool"),
            Some(("summary".to_string(), Some("Café Tool".to_string())))
        );
        assert_eq!(
            spec_tag_macro("summary:"),
            Some(("summary".to_string(), None))
        );
    }
    #[test]
    fn macro_carrying_malformed_release_never_ties() {
        // The same raw spelling carrying a macro is not the
        // same release: the macro expansion differs per spec,
        // so a tied epoch+version is unjudgeable, never Equal.
        for (new, base) in [
            (
                "%define r 1\nName: foo\nVersion: 2.0\nRelease: <CI_CNT>.%{r}\n",
                "%define r 2\nName: foo\nVersion: 2.0\nRelease: <CI_CNT>.%{r}\n",
            ),
            (
                "Name: foo\nVersion: 2.0\nRelease: %(echo 1)\n",
                "Name: foo\nVersion: 2.0\nRelease: %(echo 1)\n",
            ),
            (
                "%if 1\n%define r 1\n%endif\nName: foo\nVersion: 2.0\nRelease: %{r}\n",
                "%if 1\n%define r 2\n%endif\nName: foo\nVersion: 2.0\nRelease: %{r}\n",
            ),
        ] {
            let new = parse_spec_evr(new).unwrap();
            let base = parse_spec_evr(base).unwrap();
            assert_eq!(new.compare(&base), None, "{new:?} vs {base:?}");
            assert_eq!(base.compare(&new), None, "{base:?} vs {new:?}");
        }
        // The literal build-counter spelling carried unchanged
        // still ties: no macro, so the spelling is the value.
        let new = parse_spec_evr("Name: foo\nVersion: 2.0\nRelease: <CI_CNT>.<B_CNT>\n").unwrap();
        let base = parse_spec_evr("Name: foo\nVersion: 2.0\nRelease: <CI_CNT>.<B_CNT>\n").unwrap();
        assert_eq!(new.compare(&base), Some(Ordering::Equal));
        // The placeholder against a concrete release ties in
        // both directions: it is OBS-assigned at build time,
        // not a release value to order against.
        let concrete = parse_spec_evr("Name: foo\nVersion: 2.0\nRelease: 0\n").unwrap();
        assert_eq!(new.compare(&concrete), Some(Ordering::Equal));
        assert_eq!(concrete.compare(&new), Some(Ordering::Equal));
        // Against an absent or ambiguous release it does not
        // tie: the other side's release is unread, not
        // concrete, so the comparison stays unjudgeable.
        let absent = parse_spec_evr("Name: foo\nVersion: 2.0\n").unwrap();
        assert_eq!(new.compare(&absent), None);
        assert_eq!(absent.compare(&new), None);
    }

    #[test]
    fn duplicate_tags_are_unjudgeable_even_with_identical_spelling() {
        // A duplicate tag is unjudgeable per the stated
        // semantics: identical raw macro spelling can expand
        // differently after a redefinition between the tags,
        // and rpmspec rejects a duplicated tag outright.
        assert_eq!(
            parse_spec_evr(
                "%define e 2\nName: foo\nEpoch: %{e}\n%define e 0\nEpoch: %{e}\nVersion: 2.0\nRelease: 0\n"
            ),
            Err(SpecEvrError::MalformedEpoch)
        );
        assert_eq!(
            parse_spec_evr(
                "%define v 2.0\nName: foo\nVersion: %{v}\n%define v 1.0\nVersion: %{v}\nRelease: 0\n"
            ),
            Err(SpecEvrError::MalformedVersion)
        );
        let duplicate_release = parse_spec_evr(
            "%define r 2\nName: foo\nVersion: 2.0\nRelease: %{r}\n%define r 1\nRelease: %{r}\n",
        )
        .unwrap();
        assert_eq!(duplicate_release.release, SpecRelease::Ambiguous);
        assert_eq!(
            parse_spec_name("%define n foo\nName: %{n}\n%define n bar\nName: %{n}\nVersion: 2.0\n"),
            None
        );
        // Identical literal duplicates and a guarded
        // restatement are duplicates too.
        assert_eq!(
            parse_spec_evr("Name: foo\nEpoch: 1\nEpoch: 1\nVersion: 2.0\nRelease: 0\n"),
            Err(SpecEvrError::MalformedEpoch)
        );
        assert_eq!(
            parse_spec_evr("Name: foo\nVersion: 2.0\nVersion: 2.0\nRelease: 0\n"),
            Err(SpecEvrError::MalformedVersion)
        );
        assert_eq!(
            parse_spec_version("Name: foo\nVersion: 2.0\n%if 1\nVersion: 2.0\n%endif\n"),
            None
        );
        assert_eq!(
            parse_spec_evr("Name: foo\nVersion: 2.0\nRelease: 1\nRelease: 1\n")
                .unwrap()
                .release,
            SpecRelease::Ambiguous
        );
        assert_eq!(
            parse_spec_name("Name: foo\nName: foo\nVersion: 2.0\n"),
            None
        );
    }

    #[test]
    fn present_empty_tags_are_unjudgeable_not_absent() {
        // Only a truly absent Epoch: is epoch 0; a present
        // but empty (or comment-only) tag is malformed.
        assert_eq!(
            parse_spec_evr("Name: foo\nVersion: 2.0\nRelease: 0\n")
                .unwrap()
                .epoch,
            0
        );
        for epoch in ["Epoch:\n", "Epoch:   \n", "Epoch: # comment\n"] {
            assert_eq!(
                parse_spec_evr(&format!("Name: foo\n{epoch}Version: 2.0\nRelease: 0\n")),
                Err(SpecEvrError::MalformedEpoch),
                "{epoch:?}"
            );
        }
        // An empty Epoch: beside a valued one is no rescue.
        assert_eq!(
            parse_spec_evr("Name: foo\nEpoch:\nEpoch: 1\nVersion: 2.0\nRelease: 0\n"),
            Err(SpecEvrError::MalformedEpoch)
        );
        for version in ["Version:\n", "Version: # comment\n"] {
            assert_eq!(
                parse_spec_evr(&format!("Name: foo\n{version}Release: 0\n")),
                Err(SpecEvrError::MalformedVersion),
                "{version:?}"
            );
        }
        // Empty Release: on both sides never ties equal, and
        // one-sided empty against absent is unjudgeable too.
        for release in ["Release:\n", "Release: # comment\n"] {
            let new = parse_spec_evr(&format!("Name: foo\nVersion: 2.0\n{release}")).unwrap();
            assert_eq!(new.release, SpecRelease::Ambiguous, "{release:?}");
            let same = parse_spec_evr(&format!("Name: foo\nVersion: 2.0\n{release}")).unwrap();
            assert_eq!(new.compare(&same), None, "{release:?}");
            let absent = parse_spec_evr("Name: foo\nVersion: 2.0\n").unwrap();
            assert_eq!(new.compare(&absent), None, "{release:?}");
        }
        for name in ["Name:\n", "Name: # comment\n"] {
            assert_eq!(
                parse_spec_name(&format!("{name}Version: 2.0\n")),
                None,
                "{name:?}"
            );
        }
    }
}
