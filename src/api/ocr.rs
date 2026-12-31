//! Store-only OCR detail. Classify the original entry, never the clipped display copy.
use super::{Config, QueueEntry, escape_html};
use crate::live_executor::LOG_FILE;
use crate::queue::{OCR_REVIEW_STEP, VerdictProof};
use crate::worker::{
    OcrFinding, OcrGrade, OcrSummary, OcrVerdictKind, carries_no_go_excerpt,
    public_escalation_reason as safe_reason, sensitive_evidence, valid_gate_stamp_tree,
};
use std::fmt::Write;

fn withhold_evidence(entry: &QueueEntry) -> bool {
    let (Some(verdict), Some(filing)) = (&entry.ocr_verdict, &entry.pending_filing) else {
        return true;
    };
    entry.ocr_evidence_sensitive()
        || entry.spawn_record.is_some()
        || !valid_gate_stamp_tree(verdict.tree())
        || filing.tree != verdict.tree()
        || !entry.stored_stamp_proves_tree(filing)
}

pub fn reason(entry: &QueueEntry) -> Option<&str> {
    entry.escalation_reason.as_deref().map(safe_reason)
}

fn scrub(text: &mut String) {
    let public = safe_reason(text);
    if public != text {
        *text = public.to_owned();
    }
}

/// One text scrubbed exactly as the served record scrubs it.
pub(crate) fn scrubbed(text: &str) -> String {
    safe_reason(text).to_owned()
}

// Match the UUID and numeric fallback from new_run_id_with_prefix.
fn generated_run_id(run: &str) -> bool {
    if run.len() == 36
        && run.bytes().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            14 => b == b'4',
            19 => matches!(b, b'8' | b'9' | b'a' | b'b'),
            _ => b.is_ascii_hexdigit() && !b.is_ascii_uppercase(),
        })
    {
        return true;
    }
    let mut parts = run.split('-');
    matches!(parts.next(), Some("opencode" | "muse" | "external"))
        && (0..3).all(|_| {
            parts
                .next()
                .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
        })
        && parts.next().is_none()
}

// A filename alone cannot distinguish a crash pointer from a finding excerpt.
fn crash_log_matches(config: &Config, run: &str, evidence: &str) -> bool {
    let Some(agent) = &config.agent else {
        return false;
    };
    let root = std::path::Path::new(&agent.workdir_root);
    root.is_absolute()
        && !root
            .components()
            .any(|c| c == std::path::Component::ParentDir)
        && run.len() <= 64
        && generated_run_id(run)
        && root.join(run).join(LOG_FILE).to_str() == Some(evidence)
        && evidence
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/._-".contains(&b))
        && !sensitive_evidence(evidence)
}

pub(crate) fn safe_record(entry: &QueueEntry, config: &Config) -> QueueEntry {
    let mut record = entry.clone();
    record.ocr_verdict = entry
        .ocr_verdict
        .as_ref()
        .map(|v| OcrSummary::bounded(v, withhold_evidence(entry)).verdict);
    if let Some(summary) = &mut record.blocked_ocr {
        let clipped = OcrSummary::bounded(&summary.verdict, true);
        summary.verdict = clipped.verdict;
        summary.truncated |= clipped.truncated;
    }
    if let Some(handoff) = &mut record.handoff {
        let crash_run = handoff.crash_log_run_id.take();
        let safe_crash = crash_run.as_deref().is_some_and(|run| {
            !entry.ocr_evidence_sensitive()
                && entry.pending_filing.is_none()
                && entry.spawn_record.is_none()
                && handoff.kind == crate::queue::HandoffKind::Llm
                && handoff.tried.is_empty()
                && handoff.options.is_empty()
                && !carries_no_go_excerpt(&handoff.unknown)
                && crash_log_matches(config, run, &handoff.evidence)
        });
        if handoff.step == OCR_REVIEW_STEP
            || carries_no_go_excerpt(&handoff.evidence)
            || entry.blocked_ocr.is_some()
            || ((entry.ocr_verdict.is_some() || crash_run.is_some()) && !safe_crash)
        {
            handoff.evidence = "[withheld]".into();
        }
        handoff.tried.iter_mut().for_each(scrub);
        scrub(&mut handoff.unknown);
        scrub(&mut handoff.fingerprint);
        handoff.options.iter_mut().for_each(scrub);
    }
    for decision in [
        &mut record.handoff_decision,
        &mut record.graduation_decision,
        &mut record.ocr_waiver_decision,
    ]
    .into_iter()
    .flatten()
    {
        scrub(&mut decision.fingerprint);
        scrub(&mut decision.decision);
    }
    record.escalation_reason = reason(entry).map(str::to_owned);
    // Residual free text beside the escalation fields: the
    // declined filing's comment is untrusted forge text and
    // the bounded-wait reason is daemon text naming the wait,
    // so an excerpt collapses there too; ordinary text
    // crosses verbatim.
    if let Some(declined) = &mut record.declined_filing {
        scrub(&mut declined.comment);
    }
    if let Some(wait) = &mut record.wait {
        scrub(&mut wait.reason);
    }
    for event in &mut record.events {
        event.blocker.iter_mut().for_each(scrub);
        event.ask.iter_mut().for_each(scrub);
        event.next.iter_mut().for_each(scrub);
        event.options.iter_mut().for_each(scrub);
    }
    for marker in [
        &mut record.escalation_pending,
        &mut record.escalation_notified,
    ]
    .into_iter()
    .flatten()
    {
        scrub(&mut marker.reason);
        scrub(&mut marker.fingerprint);
        marker.options.iter_mut().for_each(scrub);
    }
    record
}

pub struct View {
    pub verdict: String,
    pub binding: &'static str,
    pub grader: Option<String>,
    pub tree: Option<String>,
    pub findings: Vec<OcrFinding>,
    pub truncated: bool,
}

impl View {
    pub fn new(entry: &QueueEntry) -> Self {
        let filing = entry.pending_filing.as_ref();
        let proof = filing.map(|f| entry.ocr_verdict_proof(f));
        let blocked = entry.blocked_ocr.as_ref().filter(|_| filing.is_none());
        let Some(source) = blocked.map(|b| &b.verdict).or(entry.ocr_verdict.as_ref()) else {
            return Self {
                verdict: "Missing".to_string(),
                binding: "No OCR verdict recorded",
                grader: None,
                tree: None,
                findings: vec![],
                truncated: false,
            };
        };
        let (binding, bound_proof) = if entry.spawn_record.is_some() {
            ("Previous run · new review pending", None)
        } else if !valid_gate_stamp_tree(source.tree()) {
            ("Unverifiable · invalid reviewed tree", None)
        } else if proof == Some(VerdictProof::WrongTree)
            || entry
                .gate_stamp
                .as_ref()
                .is_some_and(|s| !s.tree.is_empty() && s.tree != source.tree())
        {
            let mismatch = if blocked.is_some() {
                "Tree mismatch · blocked tree differs from stored stamp, no pending filing"
            } else {
                "Tree mismatch · superseded review"
            };
            (mismatch, None)
        } else if let Some(filing) = filing {
            if entry.stored_stamp_proves_tree(filing) {
                ("Stored stamp matches the filing tree", proof)
            } else if entry
                .gate_stamp
                .as_ref()
                .filter(|stamp| stamp.tree == filing.tree)
                .is_some_and(|stamp| stamp.provenance_gap().is_some())
            {
                // The stored leg failed on provenance (legacy or
                // inconsistent stamp, unattributed sub-record)
                // with build/review proof present: name that, not
                // missing proof.
                (
                    "Unverifiable · unattributed or inconsistent evidence provenance",
                    None,
                )
            } else {
                (
                    "Unverifiable · missing or invalid build or review proof",
                    None,
                )
            }
        } else {
            ("Unverifiable · last review, no pending filing", None)
        };
        // A bound GO carries the verdict's own provenance: a
        // daemon-grader GO reads proven even when other legs
        // keep the stamp attested, and an attested claim
        // never reads as a proven GO.
        let verdict: String = match bound_proof {
            Some(VerdictProof::CleanGo) => {
                format!("GO · {}", source.provenance().label())
            }
            Some(VerdictProof::GoWithNits) if filing.is_some_and(|f| entry.ocr_nits_waived(f)) => {
                format!("GO · {} · nits waived", source.provenance().label())
            }
            Some(VerdictProof::GoWithNits) => {
                format!("GO · {} · outstanding nits", source.provenance().label())
            }
            Some(VerdictProof::AttestedGo { .. }) => {
                "GO · attested · daemon grader required".to_string()
            }
            Some(VerdictProof::UnboundDaemonGo { .. }) => {
                "GO · unbound daemon verdict · rebuild graded".to_string()
            }
            _ if source.kind() == OcrVerdictKind::NoGo => "BLOCK".to_string(),
            _ => "Unproved · recorded GO".to_string(),
        };
        let verdict = verdict.as_str();
        let summary = OcrSummary::bounded(source, blocked.is_some() || withhold_evidence(entry));
        let mut findings = summary.verdict.findings().to_vec();
        findings.sort_by(|a, b| {
            (&a.file, a.grade == OcrGrade::Nit, a.line).cmp(&(
                &b.file,
                b.grade == OcrGrade::Nit,
                b.line,
            ))
        });
        Self {
            verdict: verdict.to_string(),
            binding,
            grader: Some(summary.verdict.grader().into()),
            tree: Some(summary.verdict.tree().into()).filter(|s: &String| !s.trim().is_empty()),
            findings,
            truncated: summary.truncated || blocked.is_some_and(|b| b.truncated),
        }
    }

    pub fn render(&self, out: &mut String) {
        self.render_with(out, &self.verdict, self.binding);
    }

    fn render_with(&self, out: &mut String, verdict: &str, binding: &str) {
        out.push_str(
            r#"<article aria-labelledby="ocr-title">
<h2 id="ocr-title">OCR Findings</h2>"#,
        );
        // Escaped like every other rendered field: the DTO
        // path carries these strings across a process
        // boundary, so they are data, never markup.
        write!(
            out,
            "<p><strong>{}</strong> · {}</p>",
            escape_html(verdict),
            escape_html(binding)
        )
        .unwrap();
        if let Some(grader) = &self.grader {
            write!(out, "<p>Reviewed tree: <code translate=\"no\">{}</code><br>Grader: <code translate=\"no\">{}</code></p>",
                wrappable(self.tree.as_deref().unwrap_or("Unknown")), wrappable(grader)).unwrap();
        }
        out.push_str(
            "<small>Stored review only. The submitter checks the live tree before filing.</small>",
        );
        for group in self
            .findings
            .chunk_by(|a, b| a.file == b.file && a.grade == b.grade)
        {
            let first = &group[0];
            let file = if first.file.trim().is_empty() {
                "Unknown file"
            } else {
                &first.file
            };
            write!(
                out,
                "<h3><code translate=\"no\">{}</code> · {:?}</h3><ul>",
                wrappable(file),
                first.grade
            )
            .unwrap();
            for f in group {
                let line = if f.line == 0 {
                    "Unknown line".into()
                } else {
                    format!("Line {}", f.line)
                };
                let evidence = if f.evidence.trim().is_empty() {
                    "Evidence unavailable"
                } else {
                    &f.evidence
                };
                write!(out, "<li><b>{line}</b> — {}</li>", wrappable(evidence)).unwrap();
            }
            out.push_str("</ul>");
        }
        if self.truncated {
            out.push_str("<p>Review truncated. Some findings or text are omitted.</p>");
        }
        out.push_str("</article>\n");
    }
}

// Permit breaks in long hashes and paths without changing the copied text.
fn wrappable(text: &str) -> String {
    let mut html = String::new();
    let mut start = 0;
    let mut run = 0;
    for (i, ch) in text.char_indices() {
        if ch.is_whitespace() {
            run = 0;
            continue;
        }
        if run == 16 {
            html.push_str(&escape_html(&text[start..i]));
            html.push_str("<wbr>");
            start = i;
            run = 0;
        }
        run += 1;
    }
    html.push_str(&escape_html(&text[start..]));
    html
}

impl View {
    /// The view as the daemon computed it, carried in the state
    /// DTO: the UI renders this instead of classifying the
    /// redacted entry it received. The verdict/binding strings
    /// are leaked to `'static` — one small leak per item-page
    /// render in a long-lived UI process is not acceptable, so
    /// this constructor is not used there; see
    /// `render_dto`.
    pub fn render_dto(out: &mut String, dto: &crate::api_dto::OcrViewDto) {
        let view = View {
            verdict: String::new(),
            binding: "",
            grader: dto.grader.clone(),
            tree: dto.tree.clone(),
            findings: dto.findings.clone(),
            truncated: dto.truncated,
        };
        view.render_with(out, &dto.verdict, &dto.binding);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn render_dto_escapes_verdict_and_binding() {
        // The DTO strings cross a process boundary: a daemon
        // answer (or a spoofed one) must not inject markup
        // into the item page through the verdict line.
        let dto = crate::api_dto::OcrViewDto {
            verdict: "<script>alert(1)</script>".to_string(),
            binding: "\"><img src=x onerror=alert(2)>".to_string(),
            grader: None,
            tree: None,
            findings: Vec::new(),
            truncated: false,
        };
        let mut out = String::new();
        View::render_dto(&mut out, &dto);
        assert!(!out.contains("<script>"), "{out}");
        assert!(!out.contains("<img"), "{out}");
        assert!(out.contains("&lt;script&gt;"), "{out}");
        assert!(out.contains("&quot;&gt;&lt;img"), "{out}");
    }
}
