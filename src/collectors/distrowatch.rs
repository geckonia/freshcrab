//! Distrowatch collector (secondary signal only).
//!
//! Distrowatch lists package versions per distribution in an HTML table.
//! It is a secondary signal: a Distrowatch-only candidate never confirms
//! on its own (see `crate::collectors`). The page is parsed with a real
//! HTML parser (`html5ever` directly), not string scanning: tag
//! case, nested tags, entities, `<script>` blocks and comments are all
//! handled by the parser, by construction. The hand-rolled scanner kept
//! producing a new edge case every review round — a `<tr` inside a
//! footer script, a missing `</tr>` merging two rows — so the
//! extraction is the parser's now. Rows and cells are read off the
//! same token stream (a second `TokenSink`), so no DOM is built at
//! all: `html5ever` ships no selector engine, `scraper` (the usual
//! selector layer) is not used — it pulls MPL-2.0 transitive crates
//! outside the repo's license allowlist — and `markup5ever_rcdom`
//! is not used either — an unlicensed, unsupported test helper.
//!
//! Two completeness invariants cannot be read off a parsed tree:
//! the HTML tree builder recovers a missing `</tr>` or `</table>`
//! silently (implied end tags, per the spec), so a truncated page
//! would read as a clean miss. They are checked first, on the token
//! stream from `html5ever`'s tokenizer (`check_table_shape`),
//! with shape tracked per table: tables nest — the live page wraps
//! its package table in layout tables — so a row opening inside a
//! nested table is a new row, not a missing `</tr>`; a row that
//! never closes before its own table closes, and a table that never
//! closes, are truncation, read Lost. The tokenizer — not string
//! scanning — decides what is a tag: a `<tr` inside a comment is
//! character data, never a row, and `<track>` is a different
//! element, never a row start. A `<tr` inside a `<script>` or
//! `<style>` block is NOT character data — the bare tokenizer
//! never switches to script/style-data state without a tree
//! builder driving it — so the sink tracks the opening
//! script/style tag and ignores every token inside one.

use crate::collectors::{Candidate, Collector, VersionOutcome};
use crate::http::{HttpClient, HttpError};
use crate::version::versions_equal;
use html5ever::tendril::StrTendril;
use html5ever::tokenizer::{
    BufferQueue, TagKind, Token, TokenSink, TokenSinkResult, Tokenizer, TokenizerOpts,
};
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::sync::Mutex;

pub const DISTROWATCH_URL: &str = "https://distrowatch.com/table.php?distribution=opensuse";

/// One open table's state: whether its current row is open and
/// the row's cells so far. One stack serves both the shape check
/// and the row extraction: `Token` is not `Clone`, so one token
/// cannot feed two sinks; the single sink below does both jobs
/// in one pass.
#[derive(Default)]
struct TableFrame {
    in_row: bool,
    row: Vec<String>,
    /// Whether the open row wraps a nested table opened in an
    /// empty cell: the row is layout, not data — it never counts
    /// as a complete row and never lands in `rows`.
    wraps_table: bool,
}

/// The shape and the rows of one page, read off a single token
/// stream: whether any table opened, whether any row opened, how
/// many rows completed, the first structural error, the stack of
/// tables still open, and the completed rows themselves. Tables
/// nest — the live Distrowatch page wraps its package table in
/// layout tables — so shape is tracked per table: a row opening
/// inside a nested table is a new row, not a missing `</tr>`.
/// `Cell`/`RefCell` because `TokenSink::process_token` takes
/// `&self`.
///
/// The sink assumes nothing about well-formedness while reading:
/// a `td` opening inside a cell closes the open one (the tree
/// builder's implied `</td>`), and a `tr` closing inside a cell
/// closes that cell too. Character tokens are the parser's
/// decoded text: entities decoded, tags inside comments never
/// tokens. Tags inside script/style blocks DO arrive as tokens —
/// the bare tokenizer never switches to script/style-data state
/// — so the sink tracks the opening script/style tag and
/// ignores every token inside one. No DOM is built at all. Text inside a
/// nested table is that table's cell text, not the outer cell's:
/// character tokens append only to the innermost open cell of
/// the innermost open table, so an outer layout cell cannot
/// absorb the whole nested table and match its concatenated
/// text as a version.
#[derive(Default)]
struct PageSink {
    tables: RefCell<Vec<TableFrame>>,
    cells: RefCell<Vec<(usize, String)>>,
    rows: RefCell<Vec<Vec<String>>>,
    saw_table: Cell<bool>,
    saw_row: Cell<bool>,
    completed_rows: Cell<usize>,
    error: Cell<Option<&'static str>>,
    /// The opening tag of the `<script>`/`<style>` block the
    /// sink is inside, if any: the bare tokenizer emits the
    /// block's content as tag tokens, so tokens inside one are
    /// code, never table structure or cell text. The opening
    /// tag — not a counter — is tracked, so an unmatched
    /// `<script>` quoted inside a script string cannot leak
    /// and swallow the rest of the page.
    raw_tag: Cell<Option<&'static str>>,
}

impl PageSink {
    /// Record the first structural error; later ones never
    /// overwrite it, so the verdict names the earliest problem.
    fn fail(&self, message: &'static str) {
        if self.error.get().is_none() {
            self.error.set(Some(message));
        }
    }

    /// Open a raw-text block, if none is open: a start tag quoted
    /// inside the block is code, not a new block. A self-closing
    /// `<script/>` opens no block: it never gets an end tag, so
    /// tracking it would open a block that never closes and swallow
    /// the rest of the page as script. Invalid HTML — script is a
    /// raw-text element — but cheap to refuse.
    fn open_raw(&self, tag: &'static str, self_closing: bool) {
        if !self_closing && self.raw_tag.get().is_none() {
            self.raw_tag.set(Some(tag));
        }
    }

    /// Close a raw-text block, but only on the end tag matching
    /// the opening tag: a `</style>` quoted inside a script
    /// string must not close the script block.
    fn close_raw(&self, tag: &'static str) {
        if self.raw_tag.get() == Some(tag) {
            self.raw_tag.set(None);
        }
    }

    /// Close the open cell of the innermost table, if any — the
    /// tree builder's implied `</td>`. A cell opened in an outer
    /// table is left alone: the nested table's cells are not its
    /// close.
    fn close_cell(&self) {
        let depth = self.tables.borrow().len();
        let cell = {
            let mut cells = self.cells.borrow_mut();
            if matches!(cells.last(), Some((cell_depth, _)) if *cell_depth == depth) {
                cells.pop().map(|(_, cell)| cell)
            } else {
                None
            }
        };
        if let Some(cell) = cell
            && let Some(frame) = self.tables.borrow_mut().last_mut()
        {
            frame.row.push(cell);
        }
    }

    /// Close the innermost table's open row, if any, landing it
    /// in `rows` — unless it wraps a nested table, in which case
    /// it is layout, not data, and never lands.
    fn close_row(&self) {
        self.close_cell();
        let mut tables = self.tables.borrow_mut();
        if let Some(frame) = tables.last_mut()
            && frame.in_row
        {
            let row = std::mem::take(&mut frame.row);
            let wraps_table = frame.wraps_table;
            frame.in_row = false;
            drop(tables);
            if !wraps_table {
                self.rows.borrow_mut().push(row);
            }
        }
    }
}

impl TokenSink for PageSink {
    type Handle = ();

    fn process_token(&self, token: Token, _line_number: u64) -> TokenSinkResult<()> {
        match token {
            Token::TagToken(tag) => match (tag.kind, &*tag.name) {
                // Raw-text elements: the bare tokenizer never
                // switches to script/style-data state (no tree
                // builder drives it), so a tag quoted inside a
                // `<script>` or `<style>` block arrives as a real
                // tag token. Track the opening tag and ignore every
                // token inside one — a quoted `<tr>` must not open
                // a row, close a cell, or land as cell text.
                (TagKind::StartTag, "script") => self.open_raw("script", tag.self_closing),
                (TagKind::StartTag, "style") => self.open_raw("style", tag.self_closing),
                (TagKind::EndTag, "script") => self.close_raw("script"),
                (TagKind::EndTag, "style") => self.close_raw("style"),
                _ if self.raw_tag.get().is_some() => {}
                (TagKind::StartTag, "table") => {
                    self.saw_table.set(true);
                    // Layout: a table opening inside an open row
                    // whose innermost cell is still empty wraps
                    // that row — the row is layout, not data, so
                    // it never counts as a complete row and never
                    // lands in `rows` (see `close_row`): a page
                    // with only a 2-cell layout row and a
                    // header-only package table reads Lost, not a
                    // clean miss. A nested table opening in a cell
                    // that already carries text is content of a
                    // data row, not a wrapper — the row still
                    // counts.
                    let (in_row, depth) = {
                        let tables = self.tables.borrow();
                        (
                            tables.last().is_some_and(|frame| frame.in_row),
                            tables.len(),
                        )
                    };
                    let wraps_row = in_row
                        && self
                            .cells
                            .borrow()
                            .last()
                            .is_some_and(|(cell_depth, cell)| {
                                *cell_depth == depth && cell.trim().is_empty()
                            });
                    if wraps_row && let Some(frame) = self.tables.borrow_mut().last_mut() {
                        frame.wraps_table = true;
                    }
                    self.tables.borrow_mut().push(TableFrame::default());
                }
                (TagKind::EndTag, "table") => {
                    // Shape: a row still open when its table closes
                    // never closed — record it before the row lands.
                    if self
                        .tables
                        .borrow()
                        .last()
                        .map(|frame| frame.in_row)
                        .unwrap_or(false)
                    {
                        self.fail("distrowatch page has a row with a missing </tr>");
                    }
                    self.close_row();
                    self.tables.borrow_mut().pop();
                }
                (TagKind::StartTag, "tr") => {
                    let has_table = !self.tables.borrow().is_empty();
                    if has_table {
                        // Shape: a row opening inside an open row of
                        // the same table means the first never closed.
                        if self
                            .tables
                            .borrow()
                            .last()
                            .map(|frame| frame.in_row)
                            .unwrap_or(false)
                        {
                            self.fail("distrowatch page has a row with a missing </tr>");
                        } else {
                            self.saw_row.set(true);
                        }
                        self.close_row();
                        if let Some(frame) = self.tables.borrow_mut().last_mut() {
                            frame.in_row = true;
                            frame.row.clear();
                            frame.wraps_table = false;
                        }
                    }
                }
                (TagKind::EndTag, "tr") => {
                    if self
                        .tables
                        .borrow()
                        .last()
                        .map(|frame| frame.in_row && !frame.wraps_table)
                        .unwrap_or(false)
                    {
                        self.completed_rows.set(self.completed_rows.get() + 1);
                    }
                    self.close_row();
                }
                (TagKind::StartTag, "td") => {
                    let in_row = self
                        .tables
                        .borrow()
                        .last()
                        .map(|frame| frame.in_row)
                        .unwrap_or(false);
                    if in_row {
                        self.close_cell();
                        let depth = self.tables.borrow().len();
                        self.cells.borrow_mut().push((depth, String::new()));
                    }
                }
                (TagKind::EndTag, "td") => self.close_cell(),
                _ => {}
            },
            // Tokens inside a script/style block are code, not
            // cell text: the bare tokenizer emits script content
            // as character tokens (and tag-like text as tag
            // tokens, ignored at the tag level above), and a cell
            // open across the block would otherwise absorb it.
            Token::CharacterTokens(text) if self.raw_tag.get().is_none() => {
                // Only the innermost open cell takes the text:
                // text inside a nested table belongs to that
                // table's cell, not to an outer layout cell that
                // happens to stay open across it. Appending to
                // every open cell let the outer cell absorb the
                // entire nested table, so a query for the layout
                // label could match the concatenated blob as the
                // version instead of missing cleanly. A cell
                // opened in an outer table is not the innermost
                // table's cell: stray text directly inside a
                // nested table (not in any of its cells) is
                // dropped, like `close_cell` drops a close for
                // a cell at another depth.
                let depth = self.tables.borrow().len();
                if let Some((cell_depth, cell)) = self.cells.borrow_mut().last_mut()
                    && *cell_depth == depth
                {
                    cell.push_str(&text);
                }
            }
            _ => {}
        }
        TokenSinkResult::Continue
    }
}

/// The completeness verdicts for a finished sink, in verdict
/// order — no table at all, then no complete row, then the
/// first structural error, then a table that never closed — so
/// a truncated page reads Lost. Completeness is proved, not assumed:
/// a row that opens inside another row of the same table and a
/// row that never closes before its own table closes are both a
/// missing `</tr>`; a cut after the last complete row (a trailing
/// `<tr`, a partial close, a dropped `</table>` footer, a cut
/// inside a later table) is truncation. Shape is tracked per
/// table, so a nested table neither hides truncation in a later
/// table nor reads a well-formed layout as Lost. Anything after
/// the last table close is ignored, and a `<tr` inside a comment
/// never opens a row: the tokenizer emits it as character data,
/// never a tag token. A `<tr` inside a script/style block DOES
/// arrive as a tag token — the sink's opening-tag tracking
/// is what keeps it from opening a row.
fn check_table_shape(sink: &PageSink) -> Result<(), HttpError> {
    if !sink.saw_row.get() && !sink.saw_table.get() {
        return Err(HttpError::Other(
            "distrowatch page carries no table rows".to_string(),
        ));
    }
    if sink.completed_rows.get() == 0 {
        return Err(HttpError::Other(
            "distrowatch page carries no complete table rows".to_string(),
        ));
    }
    if let Some(message) = sink.error.get() {
        return Err(HttpError::Other(message.to_string()));
    }
    if !sink.tables.borrow().is_empty() {
        // A row left open at end of stream is a missing `</tr>`,
        // not a truncation after complete rows: the row was
        // opened and never closed. Only a table left open with
        // every row closed reads as truncated after complete rows.
        if sink.tables.borrow().iter().any(|frame| frame.in_row) {
            return Err(HttpError::Other(
                "distrowatch page has a row with a missing </tr>".to_string(),
            ));
        }
        return Err(HttpError::Other(
            "distrowatch page is truncated after complete rows".to_string(),
        ));
    }
    Ok(())
}

/// Parse a Distrowatch package table. Returns the version of `package`,
/// or None for an unlisted package. Cells are paired (name, version)
/// inside each `<tr>` row: only a row with at least two `<td>` cells
/// counts as complete, so a header or ad row cannot misalign the
/// package rows, and a nested `<a>` inside a cell stays out of the
/// version string (the parser's text collection, not tag stripping).
/// One tokenizer pass reads the shape and the rows together; the
/// shape verdict still gates the rows, so by the time a row is
/// returned the page is known complete: an empty version on the
/// target row is not a hit, and an unlisted package on a complete
/// page reads a clean miss, never Lost.
pub fn parse_distrowatch_page(html: &str, package: &str) -> Result<Option<Candidate>, HttpError> {
    candidate(&parse_versions(html)?, package)
}

/// The page's versions by package name. A name whose duplicate
/// rows disagree carries the disagreement as its entry, scoped
/// to that name (the Anitya duplicate rule): the page is shared
/// by the whole sweep, so one package's contradictory rows read
/// Lost for that package only, never for every package the page
/// answers.
type Versions = HashMap<String, Result<String, HttpError>>;

fn candidate(versions: &Versions, package: &str) -> Result<Option<Candidate>, HttpError> {
    match versions.get(package) {
        Some(Ok(version)) => Ok(Some(Candidate {
            collector: "distrowatch",
            version: version.clone(),
            multi_source: false,
        })),
        Some(Err(error)) => Err(error.clone()),
        None => Ok(None),
    }
}

fn parse_versions(html: &str) -> Result<Versions, HttpError> {
    // One tokenizer pass feeds the single sink: it proves the
    // page complete and reads the rows together. The shape
    // verdict still gates the rows — a truncated page reads Lost
    // even when rows were extracted.
    let sink = PageSink::default();
    let input = BufferQueue::default();
    input.push_back(StrTendril::from(html));
    let tokenizer = Tokenizer::new(sink, TokenizerOpts::default());
    let _ = tokenizer.feed(&input);
    tokenizer.end();
    let sink = tokenizer.sink;
    check_table_shape(&sink)?;
    let mut saw_complete_row = false;
    let mut versions = Versions::new();
    for cells in sink.rows.into_inner() {
        if cells.len() >= 2 {
            saw_complete_row = true;
            let mut cells = cells.into_iter();
            let name = cells.next().unwrap_or_default();
            let version = crate::collectors::trim_owned(cells.next().unwrap_or_default());
            if !version.is_empty() {
                // A duplicate row naming a different version is
                // contradictory evidence for that package and
                // reads Lost when it is queried, like Anitya's
                // disagreeing duplicates: first-wins silently
                // picked one, and a page-wide failure poisoned
                // every other package on the shared page.
                // Agreement is by version equality (`2.0` and
                // `2.0.0` are one release).
                let name = crate::collectors::trim_owned(name);
                match versions.get(&name) {
                    Some(Ok(existing)) if !versions_equal(existing, &version) => {
                        versions.insert(
                            name.clone(),
                            Err(HttpError::Other(format!(
                                "distrowatch page lists {name} twice with different versions"
                            ))),
                        );
                    }
                    Some(_) => {}
                    None => {
                        versions.insert(name, Ok(version));
                    }
                }
            }
        }
    }
    if !saw_complete_row {
        return Err(HttpError::Other(
            "distrowatch page carries no complete table rows".to_string(),
        ));
    }
    Ok(versions)
}

/// The shared page for one sweep. A successful fetch
/// settles the sweep, and so does a host-wide failure: a
/// transient failure after its one bounded retry, a 403
/// client block, or a 429 throttle. Later packages read
/// the settled failure instead of repeating the requests
/// (and the retry sleep) under the shared lock per
/// package. Any other loss (a 5xx, an unparsable page)
/// settles nothing — the next package retries, as before,
/// since one request with no sleep may recover.
#[derive(Default)]
pub(crate) struct DistrowatchSweep(Mutex<Option<Result<Versions, HttpError>>>);

impl DistrowatchSweep {
    fn lock(&self) -> std::sync::MutexGuard<'_, Option<Result<Versions, HttpError>>> {
        // A panicking first lookup poisons the mutex while the
        // collector boundary degrades that package to Lost; the
        // sweep is reused for the next package, whose is_cached
        // read sits outside the boundary. Tolerate poison: the
        // settled answer is only ever a fully parsed table, a
        // settled host-wide failure, or None (a panicking first lookup
        // settles nothing and the next package retries).
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub(crate) fn is_cached(&self) -> bool {
        self.lock().is_some()
    }

    fn lookup(
        &self,
        http: &dyn HttpClient,
        package: &str,
        retry_delay: std::time::Duration,
    ) -> Result<Option<Candidate>, HttpError> {
        // Serialize the first fetch; settle a success or a
        // host-wide failure, retry other losses next package.
        let mut page = self.lock();
        if let Some(answer) = page.as_ref() {
            return match answer {
                Ok(versions) => candidate(versions, package),
                Err(error) => Err(error.clone()),
            };
        }
        let result = crate::http::retry_transient_once(retry_delay, || http.get(DISTROWATCH_URL))
            .and_then(|body| parse_versions(&body));
        match result {
            Ok(versions) => {
                // Cache the page even when this package's
                // duplicate rows disagree: the disagreement
                // is scoped to that package, and later
                // packages read the settled page.
                let hit = candidate(&versions, package);
                *page = Some(Ok(versions));
                hit
            }
            Err(error) => {
                if error.is_transient_transport() || error.is_forbidden() || error.is_rate_limited()
                {
                    *page = Some(Err(error.clone()));
                }
                Err(error)
            }
        }
    }
}

pub struct DistrowatchCollector<'a> {
    http: &'a dyn HttpClient,
    sweep: Option<&'a DistrowatchSweep>,
    /// Pause before the one transient retry (see
    /// `latest_version`).
    retry_delay: std::time::Duration,
}

impl<'a> DistrowatchCollector<'a> {
    pub fn new(http: &'a dyn HttpClient) -> Self {
        DistrowatchCollector {
            http,
            sweep: None,
            retry_delay: crate::http::TRANSIENT_RETRY_DELAY,
        }
    }

    pub(crate) fn for_sweep(http: &'a dyn HttpClient, sweep: &'a DistrowatchSweep) -> Self {
        Self {
            http,
            sweep: Some(sweep),
            retry_delay: crate::http::TRANSIENT_RETRY_DELAY,
        }
    }

    /// Set the transient-retry pause (tests use zero).
    pub fn with_retry_delay(mut self, delay: std::time::Duration) -> Self {
        self.retry_delay = delay;
        self
    }
}

impl<'a> Collector for DistrowatchCollector<'a> {
    fn name(&self) -> &'static str {
        "distrowatch"
    }

    fn latest_version(&self, package: &str) -> Result<VersionOutcome, HttpError> {
        // Distrowatch is a table scrape: no row means a miss, which
        // reads `NotFound`. It has no stable-release concept. The
        // parse/lookup keep their `Option` shape.
        // One transient retry, like the other collectors: a
        // disconnect on the single page fetch loses the source
        // for the package (and, in a sweep, whichever package
        // happened to fetch first).
        let outcome = if let Some(sweep) = self.sweep {
            sweep.lookup(self.http, package, self.retry_delay)
        } else {
            parse_distrowatch_page(
                &crate::http::retry_transient_once(self.retry_delay, || {
                    self.http.get(DISTROWATCH_URL)
                })?,
                package,
            )
        };
        outcome.map(|outcome| match outcome {
            Some(candidate) => VersionOutcome::Found(candidate),
            None => VersionOutcome::NotFound,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn concurrent_lookups_share_the_first_valid_page() {
        let http = crate::http::FakeHttpClient::new().with(
            DISTROWATCH_URL,
            "<table><tr><td>foo</td><td> </td></tr>\
             <tr><td> foo </td><td> 2 </td></tr>\
             <tr><td>foo</td><td>2.0</td></tr></table>",
        );
        let sweep = DistrowatchSweep::default();
        std::thread::scope(|scope| {
            for package in ["foo", "missing", "Foo", "foo"] {
                let (http, sweep) = (&http, &sweep);
                scope.spawn(move || {
                    let hit = DistrowatchCollector::for_sweep(http, sweep)
                        .latest_version(package)
                        .unwrap();
                    assert_eq!(
                        hit.as_candidate().map(|c| c.version.as_str()),
                        (package == "foo").then_some("2")
                    );
                });
            }
        });
        assert_eq!(http.gets(), [DISTROWATCH_URL]);
    }

    #[test]
    fn duplicate_rows_disagreeing_read_lost() {
        // A duplicate row with a different version is
        // contradictory evidence, not first-wins; agreeing
        // spellings (`2.0` / `2.0.0`) are one release.
        let page = "<table><tr><td>foo</td><td>2.0</td></tr>\
                    <tr><td>foo</td><td>3.0</td></tr></table>";
        assert!(parse_distrowatch_page(page, "foo").is_err());
        let page = "<table><tr><td>foo</td><td>2.0</td></tr>\
                    <tr><td>foo</td><td>2.0.0</td></tr></table>";
        assert_eq!(
            parse_distrowatch_page(page, "foo")
                .unwrap()
                .unwrap()
                .version,
            "2.0"
        );
        // A disagreeing duplicate for another package does not
        // poison the queried package (the Anitya scoping): the
        // page is shared, so only the queried name's duplicate
        // disagreement reads Lost.
        let page = "<table><tr><td>foo</td><td>2.0</td></tr>\
                    <tr><td>bar</td><td>1.0</td></tr>\
                    <tr><td>bar</td><td>3.0</td></tr></table>";
        assert_eq!(
            parse_distrowatch_page(page, "foo")
                .unwrap()
                .unwrap()
                .version,
            "2.0"
        );
        assert!(parse_distrowatch_page(page, "bar").is_err());
        assert_eq!(parse_distrowatch_page(page, "missing").unwrap(), None);
        // The sweep caches the page, not a page-wide failure:
        // an unrelated package reads fine before and after the
        // disagreeing package reads Lost, with one fetch.
        let http = crate::http::FakeHttpClient::new().with(DISTROWATCH_URL, page);
        let sweep = DistrowatchSweep::default();
        for (package, version) in [
            ("foo", Some("2.0")),
            ("missing", None),
            ("foo", Some("2.0")),
        ] {
            let hit = DistrowatchCollector::for_sweep(&http, &sweep)
                .latest_version(package)
                .unwrap();
            assert_eq!(hit.as_candidate().map(|c| c.version.as_str()), version);
        }
        assert!(
            DistrowatchCollector::for_sweep(&http, &sweep)
                .latest_version("bar")
                .is_err()
        );
        assert_eq!(http.gets(), [DISTROWATCH_URL]);
    }

    #[test]
    fn panicking_first_lookup_does_not_poison_the_sweep() {
        struct PanickingHttp;
        impl HttpClient for PanickingHttp {
            fn get(&self, _url: &str) -> Result<String, HttpError> {
                panic!("garbage answer")
            }
            fn post(
                &self,
                _url: &str,
                _body: &str,
                _auth: Option<(&str, &str)>,
            ) -> Result<String, HttpError> {
                panic!("garbage answer")
            }
        }
        let sweep = DistrowatchSweep::default();
        // Package 1: the panic degrades at the collector
        // boundary; package 2 must not crash on the poisoned
        // sweep mutex outside that boundary.
        let first = crate::collectors::probe(
            &DistrowatchCollector::for_sweep(&PanickingHttp, &sweep),
            "foo",
        );
        assert!(first.1.is_err());
        assert!(!sweep.is_cached());
        let http = crate::http::FakeHttpClient::new().with(
            DISTROWATCH_URL,
            "<table><tr><td>foo</td><td>2</td></tr></table>",
        );
        let hit = DistrowatchCollector::for_sweep(&http, &sweep)
            .latest_version("foo")
            .unwrap();
        assert_eq!(hit.as_candidate().map(|c| c.version.as_str()), Some("2"));
    }

    #[test]
    fn sweep_failure_is_settled_not_retried_per_package() {
        // The page is shared by the whole sweep: a transient
        // outage gets the one bounded retry (two requests),
        // then every later package reads the settled failure
        // instead of repeating both requests and the sleep
        // under the shared lock. A page that cannot parse is
        // a non-transient loss and still retries per package.
        use crate::http::{HttpClient, HttpError};
        use std::sync::atomic::{AtomicUsize, Ordering};
        struct Down {
            calls: AtomicUsize,
        }
        impl HttpClient for Down {
            fn get(&self, _url: &str) -> Result<String, HttpError> {
                self.calls.fetch_add(1, Ordering::SeqCst);
                Err(HttpError::Transient("io: Peer disconnected".to_string()))
            }
            fn post(
                &self,
                _url: &str,
                _body: &str,
                _auth: Option<(&str, &str)>,
            ) -> Result<String, HttpError> {
                unreachable!()
            }
        }
        let http = Down {
            calls: AtomicUsize::new(0),
        };
        let sweep = DistrowatchSweep::default();
        for package in ["foo", "bar", "baz"] {
            let err = DistrowatchCollector::for_sweep(&http, &sweep)
                .with_retry_delay(std::time::Duration::ZERO)
                .latest_version(package)
                .unwrap_err();
            assert!(err.is_transient_transport(), "{err}");
        }
        assert_eq!(
            http.calls.load(Ordering::SeqCst),
            2,
            "sweep outage re-asked per package"
        );

        let http = crate::http::FakeHttpClient::new().with(DISTROWATCH_URL, "not a table");
        let sweep = DistrowatchSweep::default();
        for package in ["foo", "bar"] {
            assert!(
                DistrowatchCollector::for_sweep(&http, &sweep)
                    .with_retry_delay(std::time::Duration::ZERO)
                    .latest_version(package)
                    .is_err()
            );
        }
        assert_eq!(http.gets(), [DISTROWATCH_URL, DISTROWATCH_URL]);

        // A host-wide refusal (403 client block, 429
        // throttle) on the single shared page settles the
        // sweep too: re-asking per package only repeats a
        // known answer under the shared lock.
        for status in [403, 429] {
            let http =
                crate::http::FakeHttpClient::new().with_status(DISTROWATCH_URL, status, "refused");
            let sweep = DistrowatchSweep::default();
            for package in ["foo", "bar", "baz"] {
                let err = DistrowatchCollector::for_sweep(&http, &sweep)
                    .with_retry_delay(std::time::Duration::ZERO)
                    .latest_version(package)
                    .unwrap_err();
                assert!(
                    err.is_forbidden() || err.is_rate_limited(),
                    "{status}: {err}"
                );
            }
            assert_eq!(
                http.gets(),
                [DISTROWATCH_URL],
                "{status} re-asked per package"
            );
        }
    }

    const FIXTURE: &str = r#"<html><body><table>
<tr><th>Package</th><th>Version</th></tr>
<tr><td class="pkg">foo</td><td>2.0</td></tr>
<tr><td class="pkg">bar</td><td>1.0</td></tr>
<tr><td class="pkg">baz</td><td>3.0~rc1</td></tr>
</table></body></html>"#;

    #[test]
    fn transient_disconnect_is_retried_once() {
        use crate::http::{HttpClient, HttpError};
        use std::sync::atomic::{AtomicUsize, Ordering};
        struct Flaky {
            calls: AtomicUsize,
        }
        impl HttpClient for Flaky {
            fn get(&self, _url: &str) -> Result<String, HttpError> {
                if self.calls.fetch_add(1, Ordering::SeqCst) == 0 {
                    return Err(HttpError::Transient("io: Peer disconnected".to_string()));
                }
                Ok(FIXTURE.to_string())
            }
            fn post(
                &self,
                _url: &str,
                _body: &str,
                _auth: Option<(&str, &str)>,
            ) -> Result<String, HttpError> {
                unreachable!()
            }
        }
        let http = Flaky {
            calls: AtomicUsize::new(0),
        };
        let hit = DistrowatchCollector::new(&http)
            .with_retry_delay(std::time::Duration::ZERO)
            .latest_version("foo")
            .unwrap();
        assert_eq!(hit.as_candidate().map(|c| c.version.as_str()), Some("2.0"));
        assert_eq!(http.calls.load(Ordering::SeqCst), 2);
    }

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
        assert!(
            parse_distrowatch_page(
                "<table>\n<tr><td class=\"pkg\">foo</td><td></td></tr>\n</table>",
                "foo"
            )
            .unwrap()
            .is_none()
        );
    }

    #[test]
    fn script_inside_open_table_before_a_real_row_is_not_a_row() {
        // A '<tr>' quoted inside a <script> block inside an open
        // table must not open a row — and the real row after the
        // script must still parse. A script after </table> would
        // not exercise this: no table is open there, so the
        // '<tr>' start tag is ignored regardless of script
        // handling. This placement exercises the path: a phantom row
        // would read Lost (missing </tr>) instead of the real
        // row's version.
        let page = "<table>\n<tr><td class=\"pkg\">foo</td><td>2.0</td></tr>\n<script>var s='<tr>';</script>\n<tr><td class=\"pkg\">bar</td><td>3.0</td></tr>\n</table>";
        let candidate = parse_distrowatch_page(page, "bar").unwrap().unwrap();
        assert_eq!(candidate.version, "3.0");
    }

    #[test]
    fn script_inside_open_table_quoting_a_row_tag_is_not_a_row() {
        // A '<tr>' quoted inside a <script> block *inside* an
        // open table (no cell open) must not open a row: the bare
        // tokenizer emits it as a tag token, so only the sink's
        // opening-tag tracking keeps it from reading as a row
        // with a missing </tr>. Without the tracking this page
        // reads Lost; with it, a clean miss.
        let page = "<table>\n<tr><td class=\"pkg\">foo</td><td>2.0</td></tr>\n<script>var s='<tr>';</script>\n</table>";
        assert!(parse_distrowatch_page(page, "qux").unwrap().is_none());
    }

    #[test]
    fn script_inside_cell_quoting_tags_is_not_cell_text() {
        // A script block inside a cell: neither its quoted tags
        // nor its code text land in the cell — the quoted '<tr>'
        // must not open a row (which would read Lost) and the
        // code must not join the version string.
        let page = "<table>\n<tr><td class=\"pkg\">foo</td><td><script>var s='<tr>';</script>2.0</td></tr>\n</table>";
        let candidate = parse_distrowatch_page(page, "foo").unwrap().unwrap();
        assert_eq!(candidate.version, "2.0");
    }

    #[test]
    fn self_closing_script_tag_does_not_swallow_the_page() {
        // A self-closing `<script/>` opens no block: it never gets
        // an end tag, so tracking it would open a block that never
        // closes and the real row after it would never parse.
        // (Invalid HTML —
        // script is a raw-text element — but the sink refuses it
        // rather than swallowing the rest of the page.) The guard
        // is shared by `<style/>` and by a space before the slash,
        // so all three spellings are pinned here.
        for tag in ["<script/>", "<style/>", "<script />"] {
            let page = format!(
                "<table>\n<tr><td class=\"pkg\">foo</td><td>2.0</td></tr>\n{tag}\n<tr><td class=\"pkg\">bar</td><td>3.0</td></tr>\n</table>"
            );
            let candidate = parse_distrowatch_page(&page, "bar").unwrap().unwrap();
            assert_eq!(candidate.version, "3.0", "tag {tag} swallowed the page");
        }
    }

    #[test]
    fn unmatched_script_start_inside_script_string_does_not_swallow_the_page() {
        // A `<script>` quoted inside a script string — with no
        // matching `</script>` in the string — must not leak
        // depth: the real `</script>` closes the block and the
        // real row after it still parses. Counting starts left
        // depth 1 forever and swallowed the rest of the page
        // as script.
        let page = "<table>\n<tr><td class=\"pkg\">foo</td><td>2.0</td></tr>\n<script>document.write(\"<script src='x.js'>\");</script>\n<tr><td class=\"pkg\">bar</td><td>3.0</td></tr>\n</table>";
        let candidate = parse_distrowatch_page(page, "bar").unwrap().unwrap();
        assert_eq!(candidate.version, "3.0");
    }

    #[test]
    fn mismatched_style_end_inside_script_does_not_close_the_block() {
        // A `</style>` quoted inside a script string must not
        // close the script block: only the end tag matching the
        // opening tag closes it, so the quoted `<tr>` after it
        // still reads as code and the real row still parses.
        let page = "<table>\n<tr><td class=\"pkg\">foo</td><td>2.0</td></tr>\n<script>var s='</style>'; var t='<tr>';</script>\n<tr><td class=\"pkg\">bar</td><td>3.0</td></tr>\n</table>";
        let candidate = parse_distrowatch_page(page, "bar").unwrap().unwrap();
        assert_eq!(candidate.version, "3.0");
    }

    #[test]
    fn script_inside_open_row_quoting_a_full_row_is_not_a_row() {
        // A complete '<tr><td>...</td></tr>' quoted inside a
        // <script> block inside an open row must not land as a
        // phantom row: the sink's opening-tag tracking ignores
        // every tag token inside the block, not just the '<tr>'
        // start tag. Without it the quoted '<tr>' opens a row
        // inside the open one and the page reads Lost.
        let page = "<table>\n<tr><td class=\"pkg\">foo</td><script>var s='<tr><td>evil</td></tr>';</script><td>2.0</td></tr>\n</table>";
        let candidate = parse_distrowatch_page(page, "foo").unwrap().unwrap();
        assert_eq!(candidate.version, "2.0");
    }

    #[test]
    fn stray_text_inside_nested_table_does_not_land_in_outer_cell() {
        // Text directly inside a nested <table> (not in any of
        // its cells) is not the outer cell's text: it must not
        // append to the outer cell, where it could masquerade
        // as part of the version.
        let html = "<table>\n<tr><td class=\"pkg\">foo</td><td>1.0<table>9.9<tr><td>x</td></tr></table></td></tr>\n</table>";
        let candidate = parse_distrowatch_page(html, "foo").unwrap().unwrap();
        assert_eq!(candidate.version, "1.0");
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
        assert!(
            parse_distrowatch_page(
                "<table>\n<tr><td class=\"pkg\">foo</td><td>2.0</td>\n</table>",
                "foo"
            )
            .is_err()
        );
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
        assert!(
            parse_distrowatch_page(
                "<table>\n<tr><td class=\"pkg\">foo</td><td>2.0</td></tr>\n<tr",
                "qux"
            )
            .is_err()
        );
        // The counterfactual: without the tail the same rows read
        // a clean miss.
        assert!(
            parse_distrowatch_page(
                "<table>\n<tr><td class=\"pkg\">foo</td><td>2.0</td></tr>\n</table>",
                "qux"
            )
            .unwrap()
            .is_none()
        );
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
    fn two_cell_layout_wrapper_row_does_not_count_as_a_complete_row() {
        // A 2-cell row of a layout table wrapping a header-only
        // package table is layout, not data: the page carries no
        // complete package row and reads Lost, not a clean miss.
        // The wrapper row's second cell is a pure container for
        // the nested table; the header row carries no `<td>`.
        let page = "<table><tr><td>Firefox</td><td><table>\n<tr><th>Package</th><th>Version</th></tr>\n</table></td></tr></table>";
        assert!(parse_distrowatch_page(page, "foo").is_err());
        // The counterfactual: the same wrapper around a real
        // package row still reads the version.
        let page = "<table><tr><td>Firefox</td><td><table>\n<tr><td class=\"pkg\">foo</td><td>2.0</td></tr>\n</table></td></tr></table>";
        let candidate = parse_distrowatch_page(page, "foo").unwrap().unwrap();
        assert_eq!(candidate.version, "2.0");
    }

    #[test]
    fn truncated_close_tag_at_end_of_string_is_an_error_not_a_panic() {
        // A page ending in `</tr` (no `>`) is truncated, not
        // closed: accepting the EOS-truncated close would panic
        // advancing a fixed 5-byte stride past the end. The same
        // cut inside a cell's close tag must not panic either.
        assert!(parse_distrowatch_page(
            "<table>\n<tr><td class=\"pkg\">foo</td><td>2.0</td></tr>\n<tr><td class=\"pkg\">bar</td><td>1.0</td></tr",
            "qux"
        )
        .is_err());
        assert!(
            parse_distrowatch_page(
                "<table>\n<tr><td class=\"pkg\">foo</td><td>2.0</td</tr>\n</table>",
                "foo"
            )
            .is_err()
        );
    }

    #[test]
    fn table_close_with_whitespace_before_the_bracket_is_complete() {
        // A spec-valid `</table >` or `</TABLE\n>` footer still
        // closes the table: demanding exactly `>` right after
        // `</table` would read these as truncated-after-complete,
        // flipping Complete to Partial.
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
    fn nested_layout_table_wrapping_the_package_table_is_not_truncation() {
        // The live page wraps its package table in layout tables:
        // a row opening inside a nested table is a new row, not a
        // missing `</tr>`.
        let page = "<table><tr><td><table>\n<tr><td class=\"pkg\">foo</td><td>2.0</td></tr>\n</table></td></tr></table>";
        let candidate = parse_distrowatch_page(page, "foo").unwrap().unwrap();
        assert_eq!(candidate.version, "2.0");
        // The counterfactual: the package row in the outer table
        // still reads.
        let page = "<table><tr><td class=\"pkg\">foo</td><td>2.0</td></tr></table>";
        let candidate = parse_distrowatch_page(page, "foo").unwrap().unwrap();
        assert_eq!(candidate.version, "2.0");
    }

    #[test]
    fn outer_layout_cell_does_not_absorb_the_nested_table() {
        // A layout cell wrapping the package table must not absorb
        // the nested table's text: querying the layout label reads
        // a clean miss, never the concatenated blob as a version.
        let page = "<table><tr><td>Firefox</td><td><table>\n<tr><td class=\"pkg\">foo</td><td>2.0</td></tr>\n</table></td></tr></table>";
        assert!(parse_distrowatch_page(page, "Firefox").unwrap().is_none());
        // The package row inside still reads.
        let candidate = parse_distrowatch_page(page, "foo").unwrap().unwrap();
        assert_eq!(candidate.version, "2.0");
    }

    #[test]
    fn truncation_in_a_later_table_is_an_error() {
        // A cut inside a second table reads Lost even when the
        // target sits in the first, complete table: completeness
        // is proved for every table, not just the first.
        let page = "<table><tr><td class=\"pkg\">foo</td><td>2.0</td></tr></table><table><tr><td class=\"pkg\">bar</td><td>1.0</td>";
        assert!(parse_distrowatch_page(page, "foo").is_err());
        assert!(parse_distrowatch_page(page, "qux").is_err());
        // The counterfactual: both tables complete reads a clean miss.
        let page = "<table><tr><td class=\"pkg\">foo</td><td>2.0</td></tr></table><table><tr><td class=\"pkg\">bar</td><td>1.0</td></tr></table>";
        assert!(parse_distrowatch_page(page, "qux").unwrap().is_none());
    }

    #[test]
    fn package_row_in_a_second_table_is_read() {
        // Rows are read from every table, not just the first.
        let page = "<table><tr><td colspan=\"2\">advertisement</td></tr></table><table><tr><td class=\"pkg\">foo</td><td>2.0</td></tr></table>";
        let candidate = parse_distrowatch_page(page, "foo").unwrap().unwrap();
        assert_eq!(candidate.version, "2.0");
    }

    #[test]
    fn row_left_open_at_end_of_stream_reports_a_missing_close() {
        // A row opened and never closed at end of stream is a
        // missing `</tr>`, not a truncation after complete rows:
        // the row was opened, so the close is what is missing.
        let err = parse_distrowatch_page(
            "<table><tr><td>foo</td><td>2.0</td></tr><tr><td>bar</td><td>1.0",
            "foo",
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("missing </tr>"),
            "unexpected error: {err}"
        );
        // The counterfactual: a table left open with every row
        // closed still reads as truncated after complete rows.
        let err =
            parse_distrowatch_page("<table><tr><td>foo</td><td>2.0</td></tr>", "foo").unwrap_err();
        assert!(
            err.to_string().contains("truncated after complete rows"),
            "unexpected error: {err}"
        );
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
