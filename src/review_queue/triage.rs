//! The triage comment body and its pre-post guards: the
//! composed body for one snapshot, the approval-line refusal,
//! and the size cap. The parent module owns the records and
//! the stages that post the body; tests stay in the parent.

use super::{Classification, ReviewQueueError, SignalSnapshot};
use crate::notify::strip_newlines;

/// The triage comment body for one snapshot: the tier,
/// the matching rule, the finding, and one line per signal. The
/// body never carries the ruleset version, and it quotes no
/// submission text — the signals are summarized, never pasted —
/// so no quoted line can start with an approval trigger;
/// `check_comment_body` still verifies the composed lines before
/// posting.
pub fn triage_comment_body(snapshot: &SignalSnapshot, verdict: &Classification) -> String {
    let mut lines: Vec<String> = Vec::new();
    lines.push(format!(
        "freshcrab triage: {} — {}: {}",
        verdict.tier,
        verdict.rule.as_deref().unwrap_or("unclassified"),
        verdict.reason
    ));
    lines.push(format!(
        "build: {} (target: {})",
        snapshot.build.status, snapshot.build.target_status
    ));
    lines.push(format!("review: {}", snapshot.review.state));
    let diff = if snapshot.diff.version_bump_only {
        "version bump only".to_string()
    } else if snapshot.diff.spec_changed {
        format!("spec changed, {} file(s)", snapshot.diff.files.len())
    } else {
        format!("{} file(s)", snapshot.diff.files.len())
    };
    let changelog = if snapshot.diff.changelog_changed {
        ", changelog updated"
    } else {
        ""
    };
    let version = snapshot
        .diff
        .new_version
        .as_deref()
        // The version is submission text reaching a trusted bot
        // comment: code-format it and cap it, so a crafted
        // version cannot smuggle Markdown or a wall of text into
        // the body.
        .map_or_else(String::new, |v| {
            // Strip backticks so the version cannot close the
            // code span it is wrapped in.
            let capped: String = v
                .chars()
                .filter(|c| *c != '`')
                .take(MAX_TRIAGE_VERSION_CHARS)
                .collect();
            format!(", version `{capped}`")
        });
    lines.push(format!("diff: {diff}{changelog}{version}"));
    let author = match (
        snapshot.author.is_own_filing,
        snapshot.author.is_package_maintainer,
    ) {
        (Some(true), _) => format!("{} (freshcrab's own filing)", snapshot.author.author),
        (_, Some(true)) => format!("{} (package maintainer)", snapshot.author.author),
        _ => snapshot.author.author.clone(),
    };
    lines.push(format!("author: {author}"));
    let package = if snapshot.package.is_security == Some(true) {
        format!("{} (security update)", snapshot.package.package)
    } else if snapshot.package.is_excluded == Some(true) {
        format!("{} (excluded)", snapshot.package.package)
    } else {
        snapshot.package.package.clone()
    };
    lines.push(format!("package: {package}"));
    let server = if snapshot.server.draft {
        "draft".to_string()
    } else {
        snapshot.server.status.clone()
    };
    lines.push(format!("server: {server}"));
    // The validator evidence: the run's status, then one line per
    // finding as rule + flattened message, capped at a fixed
    // number of lines with the rest summarized — one line per
    // finding plus the per-message cap could otherwise push the
    // body past its size cap and refuse the post every run. The
    // message can carry server-served values (filenames, versions,
    // entry text), so it is flattened through the terminal-control
    // strip and capped — the full report stays on the record.
    let validator = match (&snapshot.validator.status[..], &snapshot.validator.reason) {
        ("unknown", Some(reason)) => format!("unknown — {}", flatten_validator_text(reason)),
        (status, _) => status.to_string(),
    };
    lines.push(format!("validator: {validator}"));
    for finding in snapshot
        .validator
        .findings
        .iter()
        .take(MAX_TRIAGE_FINDING_LINES)
    {
        lines.push(format!(
            "validator: {} ({}): {}",
            finding.rule,
            finding.severity,
            flatten_validator_text(&finding.message)
        ));
    }
    let remaining = snapshot
        .validator
        .findings
        .len()
        .saturating_sub(MAX_TRIAGE_FINDING_LINES);
    if remaining > 0 {
        let findings = if remaining == 1 {
            "finding"
        } else {
            "findings"
        };
        lines.push(format!(
            "validator: and {remaining} more {findings} — full report on the record"
        ));
    }
    lines.join("\n")
}

/// Flatten one line of validator evidence for the triage body:
/// strip terminal controls and line separators (a finding
/// message can carry server-served values), and cap the length
/// so one finding cannot push the body past its size cap — the
/// full message stays in the recorded report.
fn flatten_validator_text(text: &str) -> String {
    strip_newlines(text)
        .chars()
        .take(MAX_TRIAGE_FINDING_CHARS)
        .collect()
}

/// The most characters of one validator finding message (or
/// unknown-run reason) the triage body carries: long enough for
/// a filename, a version, or an entry line; short enough that a
/// hostile value cannot push the body past its size cap.
pub(super) const MAX_TRIAGE_FINDING_CHARS: usize = 256;

/// The most finding lines the triage body renders: with the
/// per-message cap, twenty worst-case lines plus the rest of
/// the body stay under the body size cap for every plausible
/// input, so a finding-heavy submission still gets its comment
/// or request-changes posted instead of refused every run. The
/// author and package lines are raw forge strings with no
/// in-code cap; the size check still refuses an overlong body.
pub(super) const MAX_TRIAGE_FINDING_LINES: usize = 20;

/// Refuse a comment body carrying a line that would read as an
/// approval on the server: a line starting with `merge ok` or
/// `@group : approve` (case-insensitive, after leading
/// whitespace — the server may trim the line before matching).
/// The check runs before posting, on the composed body.
pub fn check_comment_body(body: &str) -> Result<(), ReviewQueueError> {
    for line in body.lines() {
        let trimmed = line.trim_start().to_lowercase();
        if trimmed.starts_with("merge ok") || trimmed.starts_with("@group : approve") {
            return Err(ReviewQueueError::new(format!(
                "refusing to post a comment carrying a line starting with {line:?}: it would read as an approval"
            )));
        }
    }
    Ok(())
}

/// The most characters of a submission version the triage comment
/// carries (code-formatted): a crafted version cannot smuggle
/// Markdown or a wall of text into a trusted bot comment.
const MAX_TRIAGE_VERSION_CHARS: usize = 64;

/// The most characters a triage comment or request-changes body
/// may carry: a body past this is skipped, never posted.
const MAX_TRIAGE_BODY_CHARS: usize = 8_000;

/// Refuse a body past the size cap: a runaway body (a huge
/// version, a long reason) is skipped, never posted.
pub(super) fn check_body_size(body: &str) -> Result<(), ReviewQueueError> {
    if body.chars().count() > MAX_TRIAGE_BODY_CHARS {
        return Err(ReviewQueueError::new(format!(
            "refusing to post a {}-character body (cap {MAX_TRIAGE_BODY_CHARS})",
            body.chars().count()
        )));
    }
    Ok(())
}

/// Whether a line is a grace promise in any formatting an
/// edit can give it: Markdown emphasis, quoting, or list
/// markers around `grace: the owner has ...` still read as
/// the promise, so they never survive beside the generated
/// sentence as a second, conflicting deadline.
fn is_grace_promise_line(line: &str) -> bool {
    // Normalize the formatting an edit can give the line:
    // emphasis/code/strikethrough markers and HTML tags
    // anywhere in it, quote, heading, list (bullet,
    // ordered, task) markers before it, and any spacing
    // around the colon.
    let mut stripped = String::new();
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        match c {
            '*' | '_' | '`' | '~' => {}
            '<' => {
                for tag in chars.by_ref() {
                    if tag == '>' {
                        break;
                    }
                }
            }
            _ => stripped.push(c),
        }
    }
    let mut stripped = stripped.trim_start().to_lowercase();
    loop {
        let trimmed = stripped.trim_start();
        let rest = trimmed.trim_start_matches(['>', '#', '-', '+', ' ']);
        let rest = rest
            .strip_prefix("[ ]")
            .or_else(|| rest.strip_prefix("[x]"))
            .unwrap_or(rest);
        let digits = rest.chars().take_while(char::is_ascii_digit).count();
        let rest = if digits > 0 && rest[digits..].starts_with(['.', ')']) {
            &rest[digits + 1..]
        } else {
            rest
        };
        if rest.len() == stripped.len() {
            break;
        }
        stripped = rest.to_string();
    }
    // Token check: `grace`, optional spacing, `:`, then
    // the promise words with any spacing between them.
    let Some(rest) = stripped.trim_start().strip_prefix("grace") else {
        return false;
    };
    let Some(rest) = rest.trim_start().strip_prefix(':') else {
        return false;
    };
    let words: Vec<&str> = rest.split_whitespace().collect();
    words.len() >= 3 && words[..3] == ["the", "owner", "has"]
}

/// Compose a prepared body with the generated grace
/// sentence kept separate from the editable text: every
/// grace-promise line in the edit drops and the canonical
/// sentence for the validated tier/days stands in its
/// place (appended when the edit dropped it), so the
/// posted promise and the seeded deadline cannot disagree.
/// Approval validation and execution compose through this
/// one spelling, so a body that approves is a body that
/// posts.
pub(super) fn compose_grace_body(body: &str, sentence: &str) -> String {
    let mut replaced = false;
    let mut lines: Vec<&str> = Vec::new();
    for line in body.lines() {
        if is_grace_promise_line(line) {
            if !replaced {
                lines.push(sentence);
                replaced = true;
            }
        } else {
            lines.push(line);
        }
    }
    if !replaced {
        lines.push(sentence);
    }
    let mut out = lines.join("\n");
    if body.ends_with('\n') {
        out.push('\n');
    }
    out
}

/// The canonical grace sentence for a tier and length: the
/// one spelling preparation, approval validation, and
/// execution all generate from.
pub(super) fn grace_sentence(tier: &str, days: u64) -> String {
    let day_word = if days == 1 { "day" } else { "days" };
    format!(
        "grace: the owner has {days} {day_word} ({tier} maintainer) to fix the trivial finding."
    )
}
