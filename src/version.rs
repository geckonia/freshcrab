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
//! three. Re-evaluated against sandogasa-rpmvercmp 0.29.1 (2026-12-18):
//! the crate still diverges on all three (huge epoch sorts below a real
//! epoch, `foo:1.0` reads equal to `1.0`, `1.0-` reads newer than `1.0`),
//! so the local splitting stays until upstream semantics match.

use std::cmp::Ordering;

// The segment comparison core lives in the `sandogasa-rpmvercmp` crate;
// `compare_evr` below keeps freshcrab's own EVR splitting (see the module
// docs) on top of it. The re-export keeps `crate::version::rpmvercmp` the
// name every caller already uses.
pub use sandogasa_rpmvercmp::rpmvercmp;

fn parse_epoch(version: &str) -> (u64, &str) {
    if let Some((epoch, rest)) = version.split_once(':')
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
/// Accepts "1.0-1", "2:1.0-1", or a bare version. The epoch defaults to 0;
/// the release defaults to "".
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

/// True if `candidate` is a newer version than `current`.
pub fn is_newer(candidate: &str, current: &str) -> bool {
    compare_evr(candidate, current) == Ordering::Greater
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

/// The value of one `Tag:` spec line: the tag matches
/// ASCII-casefolded, a trailing comment is not part of the
/// value, and the value is the first whitespace token after
/// the tag.
fn spec_tag_line(line: &str, tag: &str) -> Option<String> {
    let trimmed = line.trim_start();
    // `to_ascii_lowercase` preserves byte length, so offsets in
    // the lowercased line are offsets in the original.
    let lower = trimmed.to_ascii_lowercase();
    lower.strip_prefix(tag)?;
    let rest = &trimmed[tag.len()..];
    let value = rest.split('#').next().unwrap_or(rest).trim();
    let value = value.split_whitespace().next().unwrap_or("");
    if value.is_empty() {
        return None;
    }
    Some(value.to_string())
}

/// True for a version value that names the `version` macro
/// (`%{version}` / `%version`, either case) instead of stating
/// a version.
pub fn is_version_macro_reference(value: &str) -> bool {
    value.eq_ignore_ascii_case("%{version}") || value.eq_ignore_ascii_case("%version")
}

/// One `%define` / `%global` line: `(name, value)`, the value
/// `None` when the definition carries none, or `None` when the
/// line is not a definition. The keyword matches
/// ASCII-casefolded and needs a following space
/// (`%defineversion` is a macro invocation, not a definition);
/// the name is one word and the value is the rest of the line
/// with a trailing comment stripped. This is the one macro
/// definition reader: the `Version:` expansion below and the
/// Source0 resolution both read definitions through it.
fn spec_macro_definition_parts(line: &str) -> Option<(String, Option<String>)> {
    let trimmed = line.trim_start();
    let lower = trimmed.to_ascii_lowercase();
    let after_keyword = lower
        .strip_prefix("%define")
        .or_else(|| lower.strip_prefix("%global"))?;
    if !after_keyword.is_empty() && !after_keyword.starts_with(char::is_whitespace) {
        return None;
    }
    // Offsets in the lowercased line are offsets in the original.
    let after_keyword = &trimmed[trimmed.len() - after_keyword.len()..];
    let mut parts = after_keyword.split_whitespace();
    let name = parts.next()?;
    let rest = after_keyword.trim_start();
    let rest = rest[name.len()..].trim_start();
    let value = rest.split('#').next().unwrap_or("").trim();
    let value = if value.is_empty() {
        None
    } else {
        Some(value.to_string())
    };
    Some((name.to_string(), value))
}

/// The macro name of one `%undefine` line, or `None` when the
/// line is not an undefinition. The keyword matches
/// ASCII-casefolded and needs a following space, like the
/// definition reader.
fn spec_macro_undefinition(line: &str) -> Option<String> {
    let trimmed = line.trim_start();
    let lower = trimmed.to_ascii_lowercase();
    let after_keyword = lower.strip_prefix("%undefine")?;
    if !after_keyword.is_empty() && !after_keyword.starts_with(char::is_whitespace) {
        return None;
    }
    let after_keyword = &trimmed[trimmed.len() - after_keyword.len()..];
    after_keyword.split_whitespace().next().map(str::to_string)
}

/// True for a `%define` / `%global` / `%undefine` whose macro
/// name is exactly `version` (either case) — whether or not
/// it carries a value.
pub fn is_spec_version_macro(line: &str) -> bool {
    spec_macro_definition_parts(line).is_some_and(|(name, _)| name.eq_ignore_ascii_case("version"))
        || spec_macro_undefinition(line).is_some_and(|name| name.eq_ignore_ascii_case("version"))
}

/// The value of a `%define` / `%global version` definition: the
/// first whitespace token after the macro name, with a trailing
/// comment stripped — the same shape as `spec_version_line`.
/// None when the line does not define the `version` macro, or
/// when it defines it with no value.
pub fn spec_version_macro_value(line: &str) -> Option<String> {
    let (name, value) = spec_macro_definition_parts(line)?;
    if !name.eq_ignore_ascii_case("version") {
        return None;
    }
    let value = value?;
    value.split_whitespace().next().map(str::to_string)
}

/// A spec section header line (`%description`, `%changelog`,
/// ...): `Some(true)` for `%changelog`, `Some(false)` for any
/// other section, `None` when the line is not a section
/// header. The name matches ASCII-casefolded. This is the one
/// section list: the preamble readers below stop at the first
/// header, and the review-queue diff classifier resets its
/// `%changelog` tracking on it.
pub(crate) fn spec_section_header(content: &str) -> Option<bool> {
    let trimmed = content.trim();
    if !trimmed.starts_with('%') || trimmed.starts_with("%{") {
        return None;
    }
    let name = trimmed[1..]
        .split_whitespace()
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    match name.as_str() {
        "changelog" => Some(true),
        "description"
        | "prep"
        | "build"
        | "install"
        | "check"
        | "files"
        | "post"
        | "pre"
        | "preun"
        | "postun"
        | "pretrans"
        | "posttrans"
        | "package"
        | "triggerin"
        | "triggerun"
        | "triggerpostun"
        | "filetriggerin"
        | "filetriggerun"
        | "filetriggerpostun"
        | "transfiletriggerin"
        | "transfiletriggerun"
        | "transfiletriggerpostun"
        | "verifyscript"
        | "clean"
        | "patchlist"
        | "sourcelist"
        | "generate_buildrequires" => Some(false),
        _ => None,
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
        let trimmed = line.trim_start().to_ascii_lowercase();
        let directive = trimmed.split_whitespace().next().unwrap_or("");
        match directive {
            "%if" | "%ifarch" | "%ifnarch" | "%ifos" | "%ifnos" => depth += 1,
            "%endif" => depth = depth.saturating_sub(1),
            _ if directive.starts_with("%if(") => depth += 1,
            _ => {}
        }
    }
    lines
}

/// How `collect_spec_macros` resolves a macro defined more
/// than once without a guard: the `Version:` reader takes the
/// last definition, as RPM does; the Source0 reader treats
/// differing duplicates as ambiguous, so a source built from
/// either reading stays macro-tainted instead of picking one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MacroDuplicatePolicy {
    LastWins,
    Ambiguous,
}

/// Collect the preamble's `%define` / `%global` definitions
/// into the map `expand_spec_macros` reads. An empty
/// definition defines the macro as empty, clearing any
/// earlier value; `%undefine` removes it. A guarded
/// definition or undefinition makes the macro unresolvable
/// (`None` in the map, so uses stay literal) unless it
/// restates the value already in force: the condition is not
/// evaluated, so neither branch of an `%if`/`%else` pair can
/// be trusted, while an unguarded definition after the guard
/// overwrites either branch and resolves again.
pub(crate) fn collect_spec_macros(
    lines: &[(&str, bool)],
    policy: MacroDuplicatePolicy,
) -> std::collections::HashMap<String, Option<String>> {
    #[derive(Clone, PartialEq)]
    enum State {
        Value(String),
        // Guarded: the value in force depends on a condition
        // this reader does not evaluate.
        Guarded,
        // Defined twice with different text under the
        // ambiguous-duplicates policy.
        Ambiguous,
    }
    fn apply_define(
        defs: &mut std::collections::HashMap<String, State>,
        key: String,
        value: &str,
        guarded: bool,
        policy: MacroDuplicatePolicy,
    ) {
        let next = if guarded {
            match defs.get(&key) {
                Some(State::Value(existing)) if existing == value => return,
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
        defs.insert(key, next);
    }
    fn apply_undefine(
        defs: &mut std::collections::HashMap<String, State>,
        key: &str,
        guarded: bool,
    ) {
        if guarded {
            match defs.get(key) {
                // Removing an absent macro, or one already
                // unresolvable, changes nothing either way.
                None | Some(State::Guarded | State::Ambiguous) => {}
                Some(State::Value(_)) => {
                    defs.insert(key.to_string(), State::Guarded);
                }
            }
        } else {
            defs.remove(key);
        }
    }
    let mut defs: std::collections::HashMap<String, State> = std::collections::HashMap::new();
    for (line, guarded) in lines {
        if let Some(name) = spec_macro_undefinition(line) {
            // The `version` macro also answers to its canonical
            // lowercase name, whichever case named it.
            if policy == MacroDuplicatePolicy::LastWins && name.eq_ignore_ascii_case("version") {
                apply_undefine(&mut defs, "version", *guarded);
            }
            apply_undefine(&mut defs, &name, *guarded);
        } else if let Some((name, value)) = spec_macro_definition_parts(line) {
            let value = value.unwrap_or_default();
            if policy == MacroDuplicatePolicy::LastWins && name.eq_ignore_ascii_case("version") {
                apply_define(&mut defs, "version".to_string(), &value, *guarded, policy);
            }
            apply_define(&mut defs, name, &value, *guarded, policy);
        }
    }
    defs.into_iter()
        .map(|(name, state)| {
            let value = match state {
                State::Value(value) => Some(value),
                State::Guarded | State::Ambiguous => None,
            };
            (name, value)
        })
        .collect()
}

/// Expand the spec's own `%define` / `%global` macros in
/// `value`: `%{name}` and `%name` from the definitions, an
/// unknown `%{name}` left literal, `%{?name}` empty when
/// undefined, `%{?name:value}` the value when defined and
/// empty when not, `%{!?name:value}` the inverse. A
/// definition recorded as `None` (an ambiguous duplicate or
/// a guarded definition) or one rpm evaluates
/// (`%(...)`, `%{lua`) leaves the use literal. `%%` is the
/// escape for a literal `%`: it is copied through the passes
/// untouched and collapsed only after the last one, so it is
/// never re-expanded — not even when another macro in the same
/// value expands. With `preserve_version`, `%{version}` is
/// left as written: the Source0 reader reads the tag scheme
/// from it, while the `Version:` reader expands it like any
/// other macro. The output of every pass is bounded
/// (`MAX_EXPANDED_SPEC_VALUE_BYTES`): repeated macro
/// references multiply on each pass, so a value that would
/// grow past the budget stays unresolved — the input is
/// returned as written, macro and all, and the caller fails
/// closed on it instead of allocating the product.
pub(crate) fn expand_spec_macros(
    value: &str,
    defs: &std::collections::HashMap<String, Option<String>>,
    preserve_version: bool,
) -> String {
    expand_spec_macros_bounded(value, defs, preserve_version, MAX_EXPANDED_SPEC_VALUE_BYTES)
}

/// The most bytes one macro-expanded spec value may carry.
/// The values expanded here are a `Version:`, a `Name:`, a
/// `URL:`, and a `Source0:` — all far under this in a real
/// spec; the budget exists so repeated macro references
/// cannot multiply the allocation on every pass.
const MAX_EXPANDED_SPEC_VALUE_BYTES: usize = 64 * 1024;

/// `expand_spec_macros` with its output budget stated: every
/// append is checked against `max_bytes` before the buffer
/// grows, and a pass that would exceed it returns the input
/// unresolved instead of the partial expansion.
fn expand_spec_macros_bounded(
    value: &str,
    defs: &std::collections::HashMap<String, Option<String>>,
    preserve_version: bool,
    max_bytes: usize,
) -> String {
    // Append `chunk` only while the output stays within the
    // budget; false means the expansion is over budget and
    // the caller returns the input unresolved.
    fn append(out: &mut Vec<u8>, chunk: &[u8], max_bytes: usize) -> bool {
        if chunk.len() > max_bytes.saturating_sub(out.len()) {
            return false;
        }
        out.extend_from_slice(chunk);
        true
    }
    // Byte-wise: the output is built from slices of the (valid UTF-8)
    // input and definition values, so it stays valid UTF-8 without
    // ever decoding a character.
    let original = value;
    let mut value = value.to_string();
    // Whether a definition is one rpm evaluates (`%(...)`,
    // `%{lua`), checked once per macro: the check scans the
    // whole definition, so repeating it per reference is
    // quadratic in references × definition length, and the
    // output budget does not bound that scanning. The
    // definitions do not change across passes.
    let mut rpm_evaluated: std::collections::HashMap<String, bool> =
        std::collections::HashMap::new();
    for _ in 0..5 {
        let mut out: Vec<u8> = Vec::with_capacity(value.len().min(max_bytes));
        let bytes = value.as_bytes();
        let mut i = 0;
        let mut changed = false;
        // Once a braced opener finds no closing brace, no
        // later opener in this pass can find one either — its
        // suffix is a subset — so the search runs once per
        // pass, not once per opener over the whole remaining
        // suffix. Plain macros and `%%` escapes after an
        // unclosed opener still read as written.
        let mut no_closing_brace = false;
        while i < bytes.len() {
            if bytes[i] == b'%' && i + 1 < bytes.len() && bytes[i + 1] == b'%' {
                // `%%` is the escape for a literal `%`: copy both
                // bytes and never re-expand them — the collapsed
                // `%` is restored after the loop, so a `%{name}`
                // the collapse produces (or one another macro's
                // expansion in the same pass sits next to) stays
                // literal.
                if !append(&mut out, b"%%", max_bytes) {
                    return original.to_string();
                }
                i += 2;
            } else if bytes[i] == b'%' && i + 1 < bytes.len() {
                // `%{?name}`, `%{?name:value}`, `%{!?name:value}`,
                // `%{name}`, or `%name`. A braced form whose name
                // is not a macro name (`%{lua:...}`, `%{name:value}`
                // without the `?`), or whose conditional value
                // itself carries a macro, is not expanded here:
                // it stays literal, so the caller fails closed
                // instead of reading a wrong-but-plausible value.
                let (name, conditional, end) = if bytes[i + 1] == b'{' {
                    let close = if no_closing_brace {
                        None
                    } else {
                        let close = value[i + 2..].find('}');
                        no_closing_brace = close.is_none();
                        close
                    };
                    let Some(close) = close else {
                        if !append(&mut out, b"%", max_bytes) {
                            return original.to_string();
                        }
                        i += 1;
                        continue;
                    };
                    let inner = &value[i + 2..i + 2 + close];
                    let end = i + 2 + close + 1;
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
                        Some((name, text)) if conditional => (name, Some(text.to_string())),
                        Some(_) => (body, None),
                        None => (body, None),
                    };
                    let valid_name = !name.is_empty()
                        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
                    let valid_value = conditional_value
                        .as_deref()
                        .is_none_or(|text| !text.contains('%') && !text.contains('{'));
                    if !valid_name || !valid_value || (negated && conditional_value.is_none()) {
                        if !append(&mut out, &value.as_bytes()[i..end], max_bytes) {
                            return original.to_string();
                        }
                        i = end;
                        continue;
                    }
                    (
                        name.to_string(),
                        conditional.then_some((negated, conditional_value)),
                        end,
                    )
                } else {
                    let rest = &value[i + 1..];
                    let len = rest
                        .chars()
                        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                        .map(char::len_utf8)
                        .sum::<usize>();
                    if len == 0 {
                        if !append(&mut out, b"%", max_bytes) {
                            return original.to_string();
                        }
                        i += 1;
                        continue;
                    }
                    (rest[..len].to_string(), None, i + 1 + len)
                };
                if preserve_version && name == "version" {
                    if !append(&mut out, &value.as_bytes()[i..end], max_bytes) {
                        return original.to_string();
                    }
                    i = end;
                    continue;
                }
                let definition = defs.get(&name);
                let def_is_rpm_evaluated = match definition {
                    Some(Some(def)) => match rpm_evaluated.get(&name) {
                        Some(&evaluated) => evaluated,
                        None => {
                            let evaluated = def.contains("%(") || def.contains("%{lua");
                            rpm_evaluated.insert(name.clone(), evaluated);
                            evaluated
                        }
                    },
                    _ => false,
                };
                match (definition, &conditional) {
                    // Defined: `%{?name:value}` expands the
                    // value, `%{!?name:value}` nothing, and the
                    // plain forms the definition itself — unless
                    // rpm evaluates it, which stays literal.
                    (Some(Some(_)), Some((false, Some(text)))) => {
                        if !append(&mut out, text.as_bytes(), max_bytes) {
                            return original.to_string();
                        }
                        changed = true;
                    }
                    (Some(Some(_)), Some((true, Some(_)))) => {
                        changed = true;
                    }
                    (Some(Some(def)), _) if !def_is_rpm_evaluated => {
                        if !append(&mut out, def.as_bytes(), max_bytes) {
                            return original.to_string();
                        }
                        changed = true;
                    }
                    // Undefined: the conditional forms expand
                    // their value (or nothing) instead of
                    // staying literal.
                    // `%{?name}` / `%{?name:value}` with no
                    // definition expands nothing; the value is
                    // for the defined case above.
                    (None, Some((false, _))) => {
                        changed = true;
                    }
                    (None, Some((true, Some(text)))) => {
                        if !append(&mut out, text.as_bytes(), max_bytes) {
                            return original.to_string();
                        }
                        changed = true;
                    }
                    _ => {
                        // Ambiguous or guarded definition, an
                        // undefined plain macro, or a definition
                        // rpm evaluates: leave the use literal.
                        if !append(&mut out, &value.as_bytes()[i..end], max_bytes) {
                            return original.to_string();
                        }
                    }
                }
                i = end;
            } else {
                if !append(&mut out, &bytes[i..i + 1], max_bytes) {
                    return original.to_string();
                }
                i += 1;
            }
        }
        let expanded = String::from_utf8(out)
            .unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned());
        if !changed || expanded == value {
            value = expanded;
            break;
        }
        value = expanded;
    }
    // The `%%` escapes survive the passes untouched; collapse them
    // to literal `%` only now that no further expansion runs.
    value.replace("%%", "%")
}

/// Extract the Version field from a spec file, macro-expanded.
/// Returns None if absent or unresolvable. The tag matches
/// ASCII-casefolded through `spec_version_line`; the value
/// expands through the preamble's own `%define` / `%global`
/// definitions (the shared `collect_spec_macros` /
/// `expand_spec_macros` machinery the Source0 reader uses),
/// so a composite `Version: %{major}.%{minor}` reads as the
/// version it names. Definitions and tags past the first
/// section header are not preamble facts and never count; a
/// guarded (`%if`) definition or tag that could change the
/// reading makes it unresolvable instead of picking a branch.
/// The last unguarded definition of a macro wins, as in RPM.
/// A value still carrying a `%` after expansion — an undefined
/// macro, a cycle, a macro rpm evaluates — is no version: it
/// yields None, never the literal through rpmvercmp.
pub fn parse_spec_version(spec_text: &str) -> Option<String> {
    let lines = spec_preamble_lines(spec_text);
    let defs = collect_spec_macros(&lines, MacroDuplicatePolicy::LastWins);
    let mut raw: Option<String> = None;
    let mut guarded: Vec<String> = Vec::new();
    for (line, is_guarded) in &lines {
        let Some(value) = spec_version_line(line) else {
            continue;
        };
        if *is_guarded {
            guarded.push(value);
        } else if raw.is_none() {
            raw = Some(value);
        } else if raw.as_deref() != Some(value.as_str()) {
            // Two unguarded tags naming different versions:
            // which one rpm would take is not guessed here.
            return None;
        }
    }
    let raw = raw?;
    if guarded.iter().any(|value| value != &raw) {
        return None;
    }
    let expanded = expand_spec_macros(&raw, &defs, false);
    if expanded.is_empty() || expanded.contains('%') || expanded.chars().any(char::is_whitespace) {
        return None;
    }
    Some(expanded)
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
    fn equal() {
        assert_eq!(rpmvercmp("1.0", "1.0"), Ordering::Equal);
        assert_eq!(rpmvercmp("2.3.4", "2.3.4"), Ordering::Equal);
    }

    #[test]
    fn numeric_segments() {
        // Numeric comparison: 1.10 > 1.9.
        assert_eq!(rpmvercmp("1.10", "1.9"), Ordering::Greater);
        assert_eq!(rpmvercmp("1.9", "1.10"), Ordering::Less);
        assert_eq!(rpmvercmp("2.0", "10.0"), Ordering::Less);
        assert_eq!(rpmvercmp("1.0", "2.0"), Ordering::Less);
    }

    #[test]
    fn leading_zeros_ignored() {
        assert_eq!(rpmvercmp("1.01", "1.1"), Ordering::Equal);
        assert_eq!(rpmvercmp("1.001", "1.1"), Ordering::Equal);
    }

    #[test]
    fn alpha_segments() {
        assert_eq!(rpmvercmp("1.0a", "1.0b"), Ordering::Less);
        assert_eq!(rpmvercmp("1.0b", "1.0a"), Ordering::Greater);
    }

    #[test]
    fn numeric_beats_alpha() {
        assert_eq!(rpmvercmp("1.01", "1.0a"), Ordering::Greater);
        assert_eq!(rpmvercmp("1.0a", "1.01"), Ordering::Less);
    }

    #[test]
    fn longer_is_newer() {
        assert_eq!(rpmvercmp("1.0", "1.0.1"), Ordering::Less);
        assert_eq!(rpmvercmp("1.0.1", "1.0"), Ordering::Greater);
        assert_eq!(rpmvercmp("1.0", "1.0a"), Ordering::Less);
    }

    #[test]
    fn tilde_sorts_before_everything() {
        // Pre-release: 1.0~rc1 < 1.0.
        assert_eq!(rpmvercmp("1.0~rc1", "1.0"), Ordering::Less);
        assert_eq!(rpmvercmp("1.0", "1.0~rc1"), Ordering::Greater);
        assert_eq!(rpmvercmp("1.0~rc1", "1.0~rc2"), Ordering::Less);
        assert_eq!(rpmvercmp("1.0~rc1~git2", "1.0~rc1"), Ordering::Less);
    }

    #[test]
    fn caret_sorts_after_end_before_char() {
        // Post-release snapshot: 1.0 < 1.0^git1 < 1.0.1.
        assert_eq!(rpmvercmp("1.0^git1", "1.0"), Ordering::Greater);
        assert_eq!(rpmvercmp("1.0", "1.0^git1"), Ordering::Less);
        assert_eq!(rpmvercmp("1.0^git1", "1.0.1"), Ordering::Less);
        assert_eq!(rpmvercmp("1.0.1", "1.0^git1"), Ordering::Greater);
    }

    #[test]
    fn separators_skipped() {
        assert_eq!(rpmvercmp("1.0", "1-0"), Ordering::Equal);
        assert_eq!(rpmvercmp("1_0", "1.0"), Ordering::Equal);
    }

    #[test]
    fn epoch_wins() {
        assert_eq!(compare_evr("2:1.0", "1:9.9"), Ordering::Greater);
        assert_eq!(compare_evr("1:1.0", "1.0"), Ordering::Greater);
        assert_eq!(compare_evr("1.0", "1:1.0"), Ordering::Less);
    }

    #[test]
    fn version_then_release() {
        assert_eq!(compare_evr("1.0-1", "1.0-2"), Ordering::Less);
        assert_eq!(compare_evr("1.0-2", "1.0-1"), Ordering::Greater);
        assert_eq!(compare_evr("1.0-1", "1.1-1"), Ordering::Less);
        assert_eq!(compare_evr("1.0-1", "1.0-1"), Ordering::Equal);
    }

    #[test]
    fn is_newer_cases() {
        assert!(is_newer("2.0", "1.9"));
        assert!(is_newer("1.10", "1.9"));
        assert!(!is_newer("1.0~rc1", "1.0"));
        assert!(!is_newer("1.0", "1.0"));
    }

    #[test]
    fn empty_versions() {
        assert_eq!(rpmvercmp("", ""), Ordering::Equal);
        assert_eq!(rpmvercmp("", "1.0"), Ordering::Less);
        assert_eq!(rpmvercmp("1.0", ""), Ordering::Greater);
        assert!(!is_newer("", "1.0"));
        // A real version is newer than an absent (empty) one.
        assert!(is_newer("1.0", ""));
    }

    #[test]
    fn tilde_only_sorts_before_everything() {
        assert_eq!(rpmvercmp("~", "1.0"), Ordering::Less);
        assert_eq!(rpmvercmp("1.0~", "1.0"), Ordering::Less);
        assert_eq!(rpmvercmp("~", "~"), Ordering::Equal);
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
        // Repeated macro references multiply on every pass:
        // each level names the previous eight times, so the
        // five passes turn `%{l4}` into 8^4 copies of a
        // 64-byte value. Past the expansion budget the value
        // stays unresolved and reads as no version, instead
        // of allocating the product.
        let leaf = "1".repeat(64);
        let spec = format!(
            "%define l0 {leaf}\n%define l1 %{{l0}}%{{l0}}%{{l0}}%{{l0}}%{{l0}}%{{l0}}%{{l0}}%{{l0}}\n%define l2 %{{l1}}%{{l1}}%{{l1}}%{{l1}}%{{l1}}%{{l1}}%{{l1}}%{{l1}}\n%define l3 %{{l2}}%{{l2}}%{{l2}}%{{l2}}%{{l2}}%{{l2}}%{{l2}}%{{l2}}\n%define l4 %{{l3}}%{{l3}}%{{l3}}%{{l3}}%{{l3}}%{{l3}}%{{l3}}%{{l3}}\nName: foo\nVersion: %{{l4}}\n"
        );
        assert_eq!(parse_spec_version(&spec), None);
    }

    #[test]
    fn expand_spec_macros_bounded_returns_unresolved_past_the_budget() {
        // The budget is checked before the buffer grows: an
        // expansion that fits exactly expands, one byte past
        // it returns the input unresolved, and growth on a
        // later pass is bounded the same way.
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
            expand_spec_macros("%{unclosed %a", &defs, false),
            "%{unclosed 1"
        );
        assert_eq!(
            expand_spec_macros("%{unclosed %%{a}", &defs, false),
            "%{unclosed %{a}"
        );
        assert_eq!(
            expand_spec_macros("%{a} %{unclosed %{a", &defs, false),
            "1 %{unclosed %{a"
        );
    }

    #[test]
    fn expand_spec_macros_scanning_work_is_bounded() {
        // Repeated unclosed openers: each one searching the
        // whole remaining suffix for a closing brace is
        // quadratic in the input, and the output budget does
        // not bound that scanning. One failed search settles
        // every later opener in the pass. Repeated references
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
}
