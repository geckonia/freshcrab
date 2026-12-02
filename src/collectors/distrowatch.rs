//! Distrowatch collector (secondary signal only).
//!
//! Distrowatch lists package versions per distribution in an HTML table.
//! It is a secondary signal: a Distrowatch-only candidate never confirms
//! on its own (see `crate::collectors`). The parser is scoped to table
//! rows: within a `<tr>`, the first two `<td>` cells are (package,
//! version), with any nested tags stripped. Pairing inside a row (not
//! across the whole document) means a stray cell in an ad or header row
//! cannot misalign the package rows, and stripping tags keeps a nested
//! `<a>` out of the version string. The scan matches row and cell tags
//! case-insensitively with a tag-boundary check, so `<TR>` and
//! `<td class="x">` parse while `<track>` and `<tdfoo>` do not.

use crate::collectors::{Candidate, Collector};
use crate::http::{HttpClient, HttpError};

pub const DISTROWATCH_URL: &str = "https://distrowatch.com/table.php?distribution=opensuse";

/// Strip HTML tags from a string (e.g. a nested `<a>` inside a cell),
/// leaving the text. A `<` without a matching `>` drops the rest.
fn strip_tags(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut in_tag = false;
    for ch in text.chars() {
        match ch {
            '<' => in_tag = true,
            '>' => in_tag = false,
            _ if !in_tag => out.push(ch),
            _ => {}
        }
    }
    out.trim().to_string()
}

/// Case-insensitive tag search with a tag-boundary check: find
/// `<name` (or `</name` for a close tag) where the character after
/// the name is a tag boundary (ASCII whitespace, `>`, or `/` for
/// an open tag). A close tag needs a real `>` after the name
/// (ASCII whitespace allowed before it): end-of-string after the
/// name is a truncated page, not a closed row — the row advance
/// assumes the full `</name>` stride, so accepting a truncated
/// close would panic on the advance instead of reading Lost. A
/// bare substring search would match `<track>`, `<tracker>`, and
/// uppercase `<TR>` differently from a real row start, so the
/// match is case-insensitive and boundary-checked. Returns the
/// byte index of the `<`; ASCII-only, so the index is always a
/// char boundary.
fn find_open_tag(html: &str, from: usize, name: &str) -> Option<usize> {
    find_tag(html, from, name, false)
}

fn find_close_tag(html: &str, from: usize, name: &str) -> Option<usize> {
    find_tag(html, from, name, true)
}

fn find_tag(html: &str, from: usize, name: &str, close: bool) -> Option<usize> {
    let bytes = html.as_bytes();
    let name = name.as_bytes();
    // `<` + optional `/` + name + one boundary byte.
    let mut i = from;
    while i < bytes.len() {
        if bytes[i] != b'<' {
            i += 1;
            continue;
        }
        let mut j = i + 1;
        if close {
            if j >= bytes.len() || bytes[j] != b'/' {
                i += 1;
                continue;
            }
            j += 1;
        }
        if j + name.len() > bytes.len() || !bytes[j..j + name.len()].eq_ignore_ascii_case(name) {
            i += 1;
            continue;
        }
        let after = j + name.len();
        if close {
            // A close tag is only a close tag with a real `>`
            // after the name (ASCII whitespace allowed before
            // it): end-of-string is a truncated page, not a
            // closed row, and the row advance assumes the full
            // `</name>` stride, so accepting a truncated close
            // would panic on the advance.
            let mut k = after;
            while let Some(b) = bytes.get(k) {
                if b.is_ascii_whitespace() {
                    k += 1;
                } else {
                    break;
                }
            }
            if bytes.get(k) == Some(&b'>') {
                return Some(i);
            }
            i += 1;
            continue;
        }
        let boundary = match bytes.get(after) {
            None => true,
            Some(b) => b.is_ascii_whitespace() || *b == b'>' || *b == b'/',
        };
        if boundary {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// Extract the text of every `<td>...</td>` cell in `html`, in document
/// order, with nested tags stripped. Cell tags match
/// case-insensitively with a tag-boundary check, like the row
/// scan: `<TD>`, `<td class="x">`, and `<td/>` all open a cell,
/// while `<tdfoo>` does not.
fn table_cells(html: &str) -> Vec<String> {
    let mut cells = Vec::new();
    let mut rest = html;
    while let Some(td) = find_open_tag(rest, 0, "td") {
        let after_tag = match rest[td..].find('>') {
            Some(pos) => td + pos + 1,
            None => break,
        };
        let end = match find_close_tag(rest, after_tag, "td") {
            Some(pos) => pos,
            None => break,
        };
        cells.push(strip_tags(&rest[after_tag..end]));
        rest = &rest[end + "</td>".len()..];
    }
    cells
}

/// The page with `<script>...</script>` blocks and `<!-- ... -->`
/// comments removed: a `<tr` inside a footer script or a comment
/// is not a table row, so the truncated-tail check must not see
/// it. Tag matching is case-insensitive, like the row scan. An
/// unterminated script or comment runs to the end of the page.
fn strip_ignorable_sections(html: &str) -> String {
    let mut out = String::with_capacity(html.len());
    let mut rest = html;
    loop {
        let script = find_open_tag(rest, 0, "script");
        let comment = rest.find("<!--");
        let (start, is_script) = match (script, comment) {
            (Some(s), Some(c)) => {
                if s <= c {
                    (s, true)
                } else {
                    (c, false)
                }
            }
            (Some(s), None) => (s, true),
            (None, Some(c)) => (c, false),
            (None, None) => break,
        };
        out.push_str(&rest[..start]);
        if is_script {
            match find_close_tag(rest, start, "script") {
                Some(close) => match rest[close..].find('>') {
                    Some(gt) => rest = &rest[close + gt + 1..],
                    None => rest = "",
                },
                None => rest = "",
            }
        } else {
            match rest[start + "<!--".len()..].find("-->") {
                Some(end) => rest = &rest[start + "<!--".len() + end + "-->".len()..],
                None => rest = "",
            }
        }
    }
    out.push_str(rest);
    out
}

/// A complete `</table>` close tag. `find_close_tag` already
/// requires a real `>` after the name (ASCII whitespace allowed
/// before it), so a cut exactly after `</table` — missing only
/// the final `>` — is no close at all: a truncated page, not a
/// closed table. A spec-valid `</table >` or `</TABLE\n>` footer
/// still counts as closed.
fn has_complete_table_close(html: &str) -> bool {
    find_close_tag(html, 0, "table").is_some()
}

/// Parse a Distrowatch package table. Returns the version of `package`,
/// or None for an unlisted package. Cells are paired (name, version)
/// inside each `<tr>` row. A page with no table rows at all is an
/// error, not a miss: a 200-with-garbage must read Lost, never
/// NotFound — the table is gone, not the package. A page whose rows
/// never complete — `<tr` with no closing `</tr>` — is the same
/// error: a truncated page carries no usable row. A row whose
/// closing tag never comes before the next row opens is the same
/// error too: the two rows would merge and the second row's
/// package would read as a miss. A truncated tail
/// after complete rows is the same error too: the target could be
/// in the cut-off row, so the rows that did parse never prove a
/// miss. Completeness is proved, not assumed: after the last
/// complete row the tail must hold no leftover `<tr` and must
/// close the table (`</table>`) — a cut between rows, a partial
/// `</t`/`</`, or a dropped footer all read truncated. A `<tr`
/// inside a `<script>` block or a comment is not a leftover row,
/// and neither is anything after the table close. Only a row
/// with at least two cells counts as complete: a header-only page
/// (header and ad rows carry fewer cells) reads Lost, never a
/// miss. Row and cell tags match case-insensitively with a
/// tag-boundary check, so `<TR>`, `<TD>`, and `<tr class="x">`
/// all parse, while `<track>` and `<tdfoo>` do not.
pub fn parse_distrowatch_page(html: &str, package: &str) -> Result<Option<Candidate>, HttpError> {
    if find_open_tag(html, 0, "tr").is_none() {
        return Err(HttpError::Other(
            "distrowatch page carries no table rows".to_string(),
        ));
    }
    let mut rest = html;
    let mut saw_complete_row = false;
    while let Some(tr) = find_open_tag(rest, 0, "tr") {
        let row_start = match rest[tr..].find('>') {
            Some(pos) => tr + pos + 1,
            None => break,
        };
        let row_end = match find_close_tag(rest, row_start, "tr") {
            Some(pos) => pos,
            None => break,
        };
        // A new row opening inside the row span means this row
        // never closed: merging the two rows would read only the
        // first row's cells and silently miss the second row's
        // package, reporting Complete instead of Lost.
        if let Some(next_tr) = find_open_tag(rest, row_start, "tr") {
            if next_tr < row_end {
                return Err(HttpError::Other(
                    "distrowatch page has a row with a missing </tr>".to_string(),
                ));
            }
        }
        let cells = table_cells(&rest[row_start..row_end]);
        if cells.len() >= 2 {
            saw_complete_row = true;
            if cells[0] == package {
                let version = cells[1].trim().to_string();
                if !version.is_empty() {
                    return Ok(Some(Candidate {
                        collector: "distrowatch",
                        version,
                        multi_source: false,
                    }));
                }
                // An empty version is not a hit: fall through to
                // advance past the row and the completeness checks
                // below, so a truncated page whose target row
                // carries an empty version reads Lost, not a miss.
            }
        }
        rest = &rest[row_end + "</tr>".len()..];
    }
    // The no-complete-row check comes first: with no complete row
    // the loop never advanced, so `rest` still holds the full page
    // and a leftover-`<tr` check would misreport a zero-row
    // truncation as truncated-after-complete.
    if !saw_complete_row {
        return Err(HttpError::Other(
            "distrowatch page carries no complete table rows".to_string(),
        ));
    }
    // The tail after the last complete row: a leftover `<tr>`
    // before the table close means truncation — the target could
    // be in the cut-off row. A `<tr` inside a `<script>` block or
    // an HTML comment is not a row (a footer script quoting
    // '<tr>' is valid), and anything after `</table>` is not
    // table content, so both are ignored here. A missing table
    // close is truncation on its own.
    let table_end = find_close_tag(rest, 0, "table").unwrap_or(rest.len());
    let tail = strip_ignorable_sections(&rest[..table_end]);
    if find_open_tag(&tail, 0, "tr").is_some() || !has_complete_table_close(rest) {
        return Err(HttpError::Other(
            "distrowatch page is truncated after complete rows".to_string(),
        ));
    }
    Ok(None)
}

pub struct DistrowatchCollector<'a> {
    http: &'a dyn HttpClient,
}

impl<'a> DistrowatchCollector<'a> {
    pub fn new(http: &'a dyn HttpClient) -> Self {
        DistrowatchCollector { http }
    }
}

impl<'a> Collector for DistrowatchCollector<'a> {
    fn name(&self) -> &'static str {
        "distrowatch"
    }

    fn latest_version(&self, package: &str) -> Result<Option<Candidate>, HttpError> {
        let body = self.http.get(DISTROWATCH_URL)?;
        parse_distrowatch_page(&body, package)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE: &str = r#"<html><body><table>
<tr><th>Package</th><th>Version</th></tr>
<tr><td class="pkg">foo</td><td>2.0</td></tr>
<tr><td class="pkg">bar</td><td>1.0</td></tr>
<tr><td class="pkg">baz</td><td>3.0~rc1</td></tr>
</table></body></html>"#;

    #[test]
    fn package_found() {
        let candidate = parse_distrowatch_page(FIXTURE, "foo").unwrap().unwrap();
        assert_eq!(candidate.version, "2.0");
        assert_eq!(candidate.collector, "distrowatch");
        let candidate = parse_distrowatch_page(FIXTURE, "baz").unwrap().unwrap();
        assert_eq!(candidate.version, "3.0~rc1");
    }

    #[test]
    fn package_missing() {
        assert!(parse_distrowatch_page(FIXTURE, "qux").unwrap().is_none());
    }

    #[test]
    fn empty_version_target_row_falls_through_to_completeness_check() {
        // A target row carrying an empty version is not a hit: the
        // parse must still verify the tail, so a truncated page
        // reads Lost instead of a miss.
        assert!(parse_distrowatch_page(
            "<table>\n<tr><td class=\"pkg\">foo</td><td></td></tr>\n<tr><td class=\"pkg\">bar</td><td>1.0</td>\n</table>",
            "foo"
        )
        .is_err());
        // The counterfactual: a complete page with an empty-version
        // target row reads a clean miss.
        assert!(parse_distrowatch_page(
            "<table>\n<tr><td class=\"pkg\">foo</td><td></td></tr>\n</table>",
            "foo"
        )
        .unwrap()
        .is_none());
    }

    #[test]
    fn footer_script_quoting_a_row_tag_is_not_truncation() {
        // A valid footer script quoting '<tr>' is not a leftover
        // row: the page reads a clean miss, not truncated.
        let page = "<table>\n<tr><td class=\"pkg\">foo</td><td>2.0</td></tr>\n</table><script>var s='<tr>';</script>";
        assert!(parse_distrowatch_page(page, "qux").unwrap().is_none());
    }

    #[test]
    fn comment_quoting_a_row_tag_is_not_truncation() {
        // A '<tr>' inside an HTML comment after the table is not
        // a leftover row either.
        let page =
            "<table>\n<tr><td class=\"pkg\">foo</td><td>2.0</td></tr>\n</table><!-- <tr> -->";
        assert!(parse_distrowatch_page(page, "qux").unwrap().is_none());
    }

    #[test]
    fn row_missing_its_close_tag_is_an_error() {
        // A new row opening inside the row span means the first
        // row never closed: the rows must not merge into one, so
        // the page reads Lost instead of a false miss for foo.
        let page = "<table><tr><td>bar</td><tr><td>foo</td></tr></table>";
        assert!(parse_distrowatch_page(page, "foo").is_err());
    }

    #[test]
    fn page_without_table_rows_is_an_error() {
        // No `<tr>` at all: the table is gone, not the package —
        // a 200-with-garbage reads Lost, never NotFound.
        assert!(parse_distrowatch_page("<html></html>", "foo").is_err());
    }

    #[test]
    fn truncated_page_with_no_complete_row_is_an_error() {
        // A `<tr` that never closes is a truncated page, not a
        // miss: no complete row parsed, so the table is gone.
        assert!(parse_distrowatch_page(
            "<table>\n<tr><td class=\"pkg\">foo</td><td>2.0</td>\n</table>",
            "foo"
        )
        .is_err());
        assert!(parse_distrowatch_page("<table><tr", "foo").is_err());
    }

    #[test]
    fn truncated_tail_after_complete_rows_is_an_error() {
        // Complete rows plus a cut-off `<tr` is a truncated page,
        // not a miss: the target could be in the cut-off row.
        assert!(parse_distrowatch_page(
            "<table>\n<tr><td class=\"pkg\">foo</td><td>2.0</td></tr>\n<tr><td class=\"pkg\">bar</td><td>1.0</td>\n</table>",
            "qux"
        )
        .is_err());
        assert!(parse_distrowatch_page(
            "<table>\n<tr><td class=\"pkg\">foo</td><td>2.0</td></tr>\n<tr",
            "qux"
        )
        .is_err());
        // The counterfactual: without the tail the same rows read
        // a clean miss.
        assert!(parse_distrowatch_page(
            "<table>\n<tr><td class=\"pkg\">foo</td><td>2.0</td></tr>\n</table>",
            "qux"
        )
        .unwrap()
        .is_none());
    }

    #[test]
    fn garbage_page_is_an_error_not_a_miss() {
        assert!(parse_distrowatch_page("<html><body>error</body></html>", "foo").is_err());
        assert!(parse_distrowatch_page("", "foo").is_err());
    }

    #[test]
    fn nested_link_in_version_cell_is_stripped() {
        // A nested `<a>` inside the version cell stays out of the
        // version string.
        let html = r#"<table>
<tr><td class="pkg">foo</td><td><a href="/package/foo">2.0</a></td></tr>
</table>"#;
        let candidate = parse_distrowatch_page(html, "foo").unwrap().unwrap();
        assert_eq!(candidate.version, "2.0");
    }

    #[test]
    fn stray_cell_in_another_row_does_not_misalign() {
        // A single-cell row (ad / header) before the package row leaves the
        // pairing alone: cells pair inside a row.
        let html = r#"<table>
<tr><td colspan="2">advertisement</td></tr>
<tr><td class="pkg">foo</td><td>2.0</td></tr>
</table>"#;
        let candidate = parse_distrowatch_page(html, "foo").unwrap().unwrap();
        assert_eq!(candidate.version, "2.0");
    }

    #[test]
    fn row_and_cell_tags_match_case_insensitively_with_a_boundary() {
        // Uppercase tags and attributes parse; `<track>` and
        // `<tracker>` are not row starts, and `<tdfoo>` is not a
        // cell — a table followed by such a footer still reads a
        // clean miss instead of Lost.
        let html = r#"<table>
<TR><TD class="pkg">foo</TD><TD>2.0</TD></TR>
</table><track><tracker>"#;
        let candidate = parse_distrowatch_page(html, "foo").unwrap().unwrap();
        assert_eq!(candidate.version, "2.0");
        // A `<tr` without a boundary char is not a row at all.
        assert!(parse_distrowatch_page("<table><track></track></table>", "foo").is_err());
    }

    #[test]
    fn truncation_between_rows_is_an_error() {
        // A cut after `</tr>` before the next `<tr` — or to a
        // partial `</t`/`</`, or a dropped `</table>` footer — is
        // a truncated page, not a miss: completeness needs the
        // table to close, not just no leftover `<tr`.
        let cut_after_row = "<table>\n<tr><td class=\"pkg\">foo</td><td>2.0</td></tr>";
        assert!(parse_distrowatch_page(cut_after_row, "qux").is_err());
        let partial_close = "<table>\n<tr><td class=\"pkg\">foo</td><td>2.0</td></tr>\n</t";
        assert!(parse_distrowatch_page(partial_close, "qux").is_err());
        let dropped_footer = "<table>\n<tr><td class=\"pkg\">foo</td><td>2.0</td></tr>\n<tr><td class=\"pkg\">bar</td><td>1.0</td></tr>\n";
        assert!(parse_distrowatch_page(dropped_footer, "qux").is_err());
        // A cut exactly after `</table` — missing only the final
        // `>` — is truncated too, not a closed table.
        let cut_table_close = "<table>\n<tr><td class=\"pkg\">foo</td><td>2.0</td></tr>\n</table";
        assert!(parse_distrowatch_page(cut_table_close, "qux").is_err());
    }

    #[test]
    fn header_only_page_is_an_error_not_a_miss() {
        // Header and ad rows carry fewer than two `<td>` cells, so
        // they never count as complete rows: a page with no
        // two-cell row at all reads Lost.
        let header_only = "<table>\n<tr><th>Package</th><th>Version</th></tr>\n</table>";
        assert!(parse_distrowatch_page(header_only, "foo").is_err());
        let ad_only = "<table>\n<tr><td colspan=\"2\">advertisement</td></tr>\n</table>";
        assert!(parse_distrowatch_page(ad_only, "foo").is_err());
    }

    #[test]
    fn truncated_close_tag_at_end_of_string_is_an_error_not_a_panic() {
        // A page ending in `</tr` (no `>`) is truncated, not
        // closed: the old code accepted the EOS-truncated close
        // and panicked advancing a fixed 5-byte stride past the
        // end. The same cut inside a cell's close tag must not
        // panic either.
        assert!(parse_distrowatch_page(
            "<table>\n<tr><td class=\"pkg\">foo</td><td>2.0</td></tr>\n<tr><td class=\"pkg\">bar</td><td>1.0</td></tr",
            "qux"
        )
        .is_err());
        assert!(parse_distrowatch_page(
            "<table>\n<tr><td class=\"pkg\">foo</td><td>2.0</td</tr>\n</table>",
            "foo"
        )
        .is_err());
    }

    #[test]
    fn table_close_with_whitespace_before_the_bracket_is_complete() {
        // A spec-valid `</table >` or `</TABLE\n>` footer still
        // closes the table: the old completeness check demanded
        // exactly `>` right after `</table` and read these as
        // truncated-after-complete, flipping Complete to Partial.
        for footer in ["</table >", "</TABLE\n>", "</table\t>"] {
            let html =
                format!("<table>\n<tr><td class=\"pkg\">foo</td><td>2.0</td></tr>\n{footer}");
            assert!(
                parse_distrowatch_page(&html, "qux").unwrap().is_none(),
                "footer {footer:?} should read a clean miss"
            );
        }
    }

    #[test]
    fn zero_row_truncation_reports_no_complete_rows() {
        // The no-complete-row check comes first: a `<tr` that never
        // closes reports "no complete table rows", not
        // "truncated after complete rows".
        let err = parse_distrowatch_page("<table><tr", "foo").unwrap_err();
        assert!(
            err.to_string().contains("no complete table rows"),
            "unexpected error: {err}"
        );
    }
}
