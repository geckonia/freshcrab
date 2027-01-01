//! The one design-token sheet every HTML surface inlines:
//! dashboard, item, activity, scope, spend, sign-in, the 404
//! pages and the daemon-unreachable page render the same
//! vendored CSS, so the UI is self-contained (no CDN, no
//! webfont) and light/dark come from one token set.

/// Tokens + classless base, inlined in a `<style>` element by
/// every page renderer. The login screen, when it lands, uses
/// this sheet too rather than starting a third theme.
pub const THEME_CSS: &str = include_str!("theme.css");

/// The light `--bg` token, for the `theme-color` meta every
/// page carries. Pinned to the sheet's token by test, so the
/// browser chrome colour cannot drift from the page ground.
pub const THEME_COLOR_LIGHT: &str = "#f7f8f7";

/// The dark `--bg` token; see [`THEME_COLOR_LIGHT`].
pub const THEME_COLOR_DARK: &str = "#141816";

/// The `theme-color` meta pair every HTML surface carries,
/// built from the one pair of constants above: no renderer
/// hardcodes its own copy of either colour.
pub fn theme_color_meta() -> String {
    format!(
        "<meta name=\"theme-color\" media=\"(prefers-color-scheme: light)\" content=\"{THEME_COLOR_LIGHT}\">\n\
         <meta name=\"theme-color\" media=\"(prefers-color-scheme: dark)\" content=\"{THEME_COLOR_DARK}\">"
    )
}

/// The head meta every full HTML page carries: a data-URI
/// favicon, so the browser never requests `/favicon.ico`
/// only to 404 it, beside the shared theme-color pair. One
/// builder for every renderer -- dashboard, scope, spend,
/// sign-in, 404 and daemon-unreachable alike -- so a page
/// cannot quietly drop the favicon its neighbours carry.
pub fn page_head_meta() -> String {
    format!(
        "<link rel=\"icon\" href=\"data:,\">\n{}",
        theme_color_meta()
    )
}

/// The skip link every full HTML page carries as its first
/// focusable element, clipped by the sheet until focus and
/// pointing at the page's `<main id="main">`. One spelling
/// for every renderer, so the class the sheet clips cannot
/// be lost on one page while its neighbours keep it.
pub const SKIP_LINK: &str = "<a class=\"skip\" href=\"#main\">Skip to Content</a>";

/// Whitespace-normalized CSS for test assertions: runs of
/// whitespace collapse to one space and spaces around
/// punctuation drop, so reformatting a sheet (reindenting,
/// joining or splitting rules) does not break a pin, while a
/// changed selector or declaration still does. The descendant
/// combinator survives as its single space.
#[cfg(test)]
pub(crate) fn css_normalized(css: &str) -> String {
    // Punctuation whose surrounding whitespace is formatting:
    // a space before or after it never changes the rule. The
    // descendant combinator (a bare space, as in `nav a`,
    // `a [href]` or `a :hover`) is not punctuation and
    // survives; quoted strings and comments never leak into
    // the comparison (strings verbatim, comments dropped),
    // so a selector naming a different attribute value
    // cannot false-match.
    const DROP_BEFORE: &[char] = &[
        '{', '}', ':', ';', ',', '>', ')', '=', '!', '+', '~', ']', '/', '|',
    ];
    const DROP_AFTER: &[char] = &[
        '{', '}', ':', ';', ',', '>', '(', '=', '!', '+', '~', '[', '/', '|',
    ];
    // What a parenthesis holds decides whether spaces inside
    // it are formatting: a media feature, a selector list, a
    // calc() sum (where `+` needs its spaces) or a value.
    #[derive(Clone, Copy, PartialEq)]
    enum Paren {
        Media,
        Selector,
        Calc,
        Value,
    }
    let mut out = String::with_capacity(css.len());
    let mut quote: Option<char> = None;
    let mut escaped = false;
    let mut comment = false;
    let mut pending_space = false;
    // One entry per open brace: whether it holds declarations
    // (a style rule) rather than nested rules (@media …).
    let mut blocks: Vec<bool> = Vec::new();
    let mut parens: Vec<Paren> = Vec::new();
    let mut prelude_start = 0;
    let mut chars = css.chars().peekable();
    while let Some(ch) = chars.next() {
        if comment {
            if ch == '*' && chars.peek() == Some(&'/') {
                chars.next();
                comment = false;
            }
            continue;
        }
        if let Some(open) = quote {
            out.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == open {
                quote = None;
            }
            continue;
        }
        if ch == '/' && chars.peek() == Some(&'*') {
            chars.next();
            comment = true;
            pending_space = !out.is_empty();
            continue;
        }
        if ch.is_whitespace() {
            pending_space = !out.is_empty();
            continue;
        }
        if pending_space {
            // A colon at selector level starts a pseudo-class:
            // `a :hover` (descendant) is not `a:hover`. In a
            // declaration block or a media feature the space
            // before it is formatting.
            let selector_colon = ch == ':'
                && !blocks.last().copied().unwrap_or(false)
                && matches!(parens.last(), None | Some(Paren::Selector))
                && !out.ends_with(|last| DROP_AFTER.contains(&last));
            // `@media (`: the space before a media query
            // parenthesis is formatting; before any other
            // parenthesis it can be a descendant combinator
            // (`a :not(…)`), so it stays.
            let media_paren = ch == '('
                && ["@media", "@supports", "@container"]
                    .iter()
                    .any(|word| out.ends_with(word));
            // calc() sums need the spaces around `+`.
            let calc_plus =
                parens.last() == Some(&Paren::Calc) && (ch == '+' || out.ends_with('+'));
            if selector_colon
                || calc_plus
                || (!media_paren
                    && !DROP_BEFORE.contains(&ch)
                    && !out.ends_with(|last| DROP_AFTER.contains(&last)))
            {
                out.push(' ');
            }
            pending_space = false;
        }
        match ch {
            '"' | '\'' => quote = Some(ch),
            '(' => {
                let kind = if ["@media", "@supports", "@container"]
                    .iter()
                    .any(|word| out.ends_with(word))
                {
                    Paren::Media
                } else if [":not", ":is", ":where", ":has", ":matches"]
                    .iter()
                    .any(|word| out.ends_with(word))
                {
                    Paren::Selector
                } else if ["calc", "min", "max", "clamp"]
                    .iter()
                    .any(|word| out.ends_with(word))
                {
                    Paren::Calc
                } else {
                    Paren::Value
                };
                parens.push(kind);
            }
            ')' => {
                parens.pop();
            }
            '{' => {
                let prelude = out[prelude_start..].trim_start();
                let nested_rules = [
                    "@media",
                    "@supports",
                    "@keyframes",
                    "@layer",
                    "@container",
                    "@scope",
                ]
                .iter()
                .any(|at| prelude.starts_with(at));
                blocks.push(!nested_rules);
            }
            '}' => {
                blocks.pop();
                // A trailing declaration semicolon is
                // formatting; one inside a quoted string was
                // emitted verbatim above and never reaches here.
                if out.ends_with(';') {
                    out.pop();
                }
            }
            _ => {}
        }
        out.push(ch);
        if matches!(ch, '{' | '}' | ';') {
            prelude_start = out.len();
        }
    }
    // A pin ending mid-rule at a declaration semicolon
    // matches whether or not that declaration ends the rule.
    if quote.is_none() {
        while out.ends_with(';') {
            out.pop();
            if out.ends_with(['"', '\'']) {
                break;
            }
        }
    }
    out
}

/// Where `css` carries `rule` as complete selector text
/// (or a declaration), ignoring formatting whitespace.
/// Both ends must sit on a boundary: a plain substring
/// check lets `header nav ol` satisfy a `nav ol` rule
/// and `nav a[aria-current="true"] span` satisfy the
/// current-link pin, which is how the Queue/System
/// section navs lost their styling unnoticed. This is a
/// text pin, not a CSS parser: it does not judge the
/// enclosing context (@media, nesting, :where()).
#[cfg(test)]
pub(crate) fn rule_at(css: &str, rule: &str) -> Option<usize> {
    let sheet = css_normalized(css);
    let needle = css_normalized(rule);
    if needle.is_empty() {
        return None;
    }
    sheet.match_indices(&needle).find_map(|(at, _)| {
        let before_ok = matches!(
            sheet[..at].chars().next_back(),
            None | Some('}' | ',' | '{' | ';')
        ) || sheet[..at].ends_with("<style>");
        let after = sheet[at + needle.len()..].chars().next();
        let after_ok = needle.ends_with('}') || matches!(after, None | Some(',' | '{' | ';' | '}'));
        (before_ok && after_ok).then_some(at)
    })
}

/// Whether `css` carries `rule`; see [`rule_at`].
#[cfg(test)]
pub(crate) fn rule_present(css: &str, rule: &str) -> bool {
    rule_at(css, rule).is_some()
}

/// No selector list in `css` mixes a `:has()` selector
/// with a plain one: a browser without `:has()` discards
/// the whole list, so the plain selectors must stand in
/// their own rule to survive there. Shared by every
/// served sheet's tests. Quoted strings are stripped
/// first (an attribute value naming `:has(` is not a
/// selector) and matching is case-insensitive, like CSS.
#[cfg(test)]
pub(crate) fn assert_has_selectors_stand_alone(css: &str) {
    let css = css_normalized(css);
    let mut stripped = String::new();
    let mut quote = None;
    for ch in css.chars() {
        match quote {
            Some(q) if ch == q => quote = None,
            Some(_) => {}
            None if ch == '"' || ch == '\'' => quote = Some(ch),
            None => stripped.push(ch),
        }
    }
    for rule in stripped.split('{') {
        let prelude = rule.rsplit(['}', ';']).next().unwrap_or("");
        let mut depth = 0usize;
        let mut selectors = vec![String::new()];
        for ch in prelude.chars() {
            match ch {
                '(' => depth += 1,
                ')' => depth = depth.saturating_sub(1),
                ',' if depth == 0 => selectors.push(String::new()),
                _ => {}
            }
            if !(ch == ',' && depth == 0) {
                selectors.last_mut().expect("selector").push(ch);
            }
        }
        let has = selectors
            .iter()
            .filter(|s| s.to_ascii_lowercase().contains(":has("))
            .count();
        assert!(
            has == 0 || has == selectors.len(),
            "selector list mixes :has() with plain selectors: {prelude}"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::{
        SKIP_LINK, THEME_COLOR_DARK, THEME_COLOR_LIGHT, THEME_CSS,
        assert_has_selectors_stand_alone, css_normalized, page_head_meta, rule_present,
        theme_color_meta,
    };
    use std::collections::{BTreeMap, BTreeSet};

    /// Assert the sheet carries `rule`, ignoring formatting
    /// whitespace on both sides.
    fn assert_rule(rule: &str, why: &str) {
        assert!(rule_present(THEME_CSS, rule), "{why}: sheet lacks {rule}");
    }

    /// `css` with every `/* ... */` comment removed (an
    /// unterminated comment drops the rest of the sheet).
    /// Quoted strings are verbatim, as in `css_normalized`:
    /// a `/*` inside a string opens no comment and a quote
    /// inside a comment opens no string. Comments carry no
    /// tokens, classify no block and consume nothing, so
    /// every scan below runs on the stripped sheet, never
    /// the raw one.
    fn strip_comments(css: &str) -> String {
        // The same quote/comment awareness as
        // `css_normalized`: a comment opener inside a quoted
        // string (escapes honoured) is string content, and
        // a quote inside a comment opens no string.
        let mut stripped = String::with_capacity(css.len());
        let mut quote: Option<char> = None;
        let mut escaped = false;
        let mut comment = false;
        let mut chars = css.chars().peekable();
        while let Some(ch) = chars.next() {
            if comment {
                if ch == '*' && chars.peek() == Some(&'/') {
                    chars.next();
                    comment = false;
                }
                continue;
            }
            if let Some(open) = quote {
                stripped.push(ch);
                if escaped {
                    escaped = false;
                } else if ch == '\\' {
                    escaped = true;
                } else if ch == open {
                    quote = None;
                }
                continue;
            }
            if ch == '/' && chars.peek() == Some(&'*') {
                chars.next();
                comment = true;
                continue;
            }
            if matches!(ch, '"' | '\'') {
                quote = Some(ch);
            }
            stripped.push(ch);
        }
        stripped
    }

    /// No external reference in `css`: a mention inside a
    /// comment (``url(`` in prose) references nothing, so
    /// the scan runs on the comment-stripped sheet.
    fn assert_self_contained(css: &str) {
        let sheet = strip_comments(css);
        assert!(sheet.contains("system-ui"));
        for external in ["http://", "https://", "@import", "url(", "@font-face"] {
            assert!(
                !sheet.contains(external),
                "theme sheet must not reference {external}"
            );
        }
    }

    /// No retired token/selector in `css`: a mention inside
    /// a comment is not a rule, so the scan runs on the
    /// comment-stripped sheet.
    fn assert_no_dead_selectors(css: &str) {
        let sheet = strip_comments(css);
        for dead in [
            "--pill-green",
            "--pill-amber",
            "--pill-red",
            "header#top small",
            "header#top nav a[aria-current",
            "header nav a[aria-current",
        ] {
            assert!(
                !sheet.contains(dead),
                "dead token/selector must stay dropped: {dead}"
            );
        }
    }

    /// The `--name: #rrggbb` tokens of one `:root` block of
    /// `css`: the light block is the plain one, the dark
    /// block the one inside the `prefers-color-scheme: dark`
    /// media query. Parsing ignores formatting whitespace
    /// like the CSS assertions do: joined declarations and
    /// compact selectors parse the same as the laid-out sheet.
    fn tokens_from(css: &str, dark: bool) -> BTreeMap<String, String> {
        let stripped = strip_comments(css);
        let mut rest = stripped.as_str();
        loop {
            let root = rest.find(":root").expect("root block");
            let open = rest[root..].find('{').expect("root block open") + root;
            let close = rest[open..].find('}').expect("root block end") + open;
            // The dark block is the one whose preceding text
            // (since the previous block) opens the dark media
            // query, however it is spaced.
            let squashed: String = rest[..root]
                .chars()
                .filter(|c| !c.is_whitespace())
                .collect();
            if squashed.contains("prefers-color-scheme:dark") == dark {
                return rest[open + 1..close]
                    .split(';')
                    .filter_map(|decl| decl.trim().strip_prefix("--"))
                    .filter_map(|decl| decl.split_once(':'))
                    .map(|(name, value)| (name.trim().to_string(), value.trim().to_string()))
                    .collect();
            }
            rest = &rest[close + 1..];
        }
    }

    fn tokens(dark: bool) -> BTreeMap<String, String> {
        tokens_from(THEME_CSS, dark)
    }

    /// Relative luminance of one token's `#rrggbb` value. A
    /// malformed value fails naming the theme, the token and
    /// the value itself, so the failure points at the broken
    /// colour instead of a bare parse panic.
    fn luminance(theme: &str, name: &str, hex: &str) -> f64 {
        let digits = hex.strip_prefix('#').filter(|digits| {
            digits.len() == 6 && digits.bytes().all(|byte| byte.is_ascii_hexdigit())
        });
        let Some(digits) = digits else {
            panic!("{theme} theme token --{name} is not a #rrggbb colour: {hex:?}");
        };
        let channel = |i: usize| {
            let value = u8::from_str_radix(&digits[i..i + 2], 16).expect("validated hex digits")
                as f64
                / 255.0;
            if value <= 0.03928 {
                value / 12.92
            } else {
                ((value + 0.055) / 1.055).powf(2.4)
            }
        };
        0.2126 * channel(0) + 0.7152 * channel(2) + 0.0722 * channel(4)
    }

    fn contrast(
        theme: &str,
        foreground: &str,
        foreground_value: &str,
        background: &str,
        background_value: &str,
    ) -> f64 {
        let a = luminance(theme, foreground, foreground_value);
        let b = luminance(theme, background, background_value);
        let (hi, lo) = if a >= b { (a, b) } else { (b, a) };
        (hi + 0.05) / (lo + 0.05)
    }

    /// The only non-colour tokens, by exact name: a colour
    /// token named e.g. `--radius-foo` stays a colour token
    /// and cannot escape the luminance or dead-token checks
    /// behind a name prefix.
    const NON_COLOUR_TOKENS: [&str; 2] = ["radius", "radius-s"];

    fn is_colour_token(name: &str) -> bool {
        !NON_COLOUR_TOKENS.contains(&name)
    }

    /// No dead colour tokens: each one is named by an
    /// asserted contrast pair and consumed as `var(--name)`
    /// by a rule in `css`, so a token with a pair but no
    /// consumer (or a consumer but no pair) fails. Named
    /// exemptions: `--line`, the decorative hairline whose
    /// neighbouring text and `--line-strong` control borders
    /// carry the structure, is exempt from both checks;
    /// `--success` is pair-asserted but consumed outside
    /// this sheet (the run-controls sheet and the chart
    /// series in cohorts.rs/webui.rs), so it is exempt
    /// from the consumption check only.
    /// An exemption whose consumers go must go with them.
    fn assert_no_dead_colour_tokens(
        theme: &str,
        tokens: &BTreeMap<String, String>,
        asserted: &BTreeSet<&str>,
        css: &str,
    ) {
        // A `var(--name)` mention inside a comment is not
        // consumption.
        let css = strip_comments(css);
        for name in tokens.keys() {
            if !is_colour_token(name) {
                continue;
            }
            if name != "line" {
                assert!(
                    asserted.contains(name.as_str()),
                    "{theme}: --{name} renders in no asserted pair; wire it or drop it"
                );
            }
            if !matches!(name.as_str(), "line" | "success") {
                assert!(
                    css.contains(&format!("var(--{name})")),
                    "{theme}: --{name} is consumed by no rule in theme.css; \
                     wire it or drop it"
                );
            }
        }
    }

    #[test]
    fn text_token_pairs_clear_wcag_aa_in_both_themes() {
        for dark in [false, true] {
            let theme = if dark { "dark" } else { "light" };
            let tokens = tokens(dark);
            // Every token but --radius/--radius-s is a
            // colour: a malformed one fails here naming
            // itself, even when no contrast pair uses it
            // (e.g. --line).
            for (name, value) in &tokens {
                if is_colour_token(name) {
                    luminance(theme, name, value);
                }
            }
            let token = |name: &str| {
                tokens
                    .get(name)
                    .unwrap_or_else(|| panic!("{theme} theme lacks --{name}"))
                    .as_str()
            };
            // Every pair the sheet renders, on every ground
            // it renders on: a token serving opposite
            // grounds (signal, focus) is split by ground
            // above, and each half is asserted on its own
            // ground here. `asserted` collects every token
            // a pair names; the guard below fails a colour
            // token no pair names or no rule consumes.
            let mut asserted: BTreeSet<&str> = BTreeSet::new();
            let assert_pair =
                |foreground: &'static str,
                 background: &'static str,
                 minimum: f64,
                 asserted: &mut BTreeSet<&'static str>| {
                    asserted.insert(foreground);
                    asserted.insert(background);
                    let ratio = contrast(
                        theme,
                        foreground,
                        token(foreground),
                        background,
                        token(background),
                    );
                    assert!(
                        ratio >= minimum,
                        "{theme}: --{foreground} ({}) on --{background} ({}) is {ratio:.2}:1, below {minimum}:1",
                        token(foreground),
                        token(background)
                    );
                };
            // Every foreground that carries text, on every
            // surface it can sit on. Placeholder text is
            // --muted at opacity 1 (pinned below), so the
            // muted/panel pair here is its contrast pair.
            // The same pairs at 4.5:1 also cover these
            // tokens as chart series and button borders
            // (accent, danger, link, success), whose
            // non-text floor is 3:1.
            for foreground in [
                "text", "muted", "accent", "link", "success", "warning", "danger",
            ] {
                for background in ["bg", "panel", "inset"] {
                    assert_pair(foreground, background, 4.5, &mut asserted);
                }
            }
            // Filled-button text, highlighted warning text,
            // the dark chrome header (both themes), the
            // Geeko Green signal mark on chrome with its
            // chrome cut-out eyes, and the neutral status
            // pill.
            for (foreground, background) in [
                ("on-accent", "accent"),
                ("text", "mark-bg"),
                ("warning", "mark-bg"),
                ("chrome-text", "chrome"),
                ("chrome-muted", "chrome"),
                ("chrome-text", "chrome-panel"),
                ("chrome-muted", "chrome-panel"),
                ("signal", "chrome"),
                ("chrome", "signal"),
                ("pill-grey-text", "pill-grey-bg"),
            ] {
                assert_pair(foreground, background, 4.5, &mut asserted);
            }
            // Non-text UI at WCAG 3:1, each token on the
            // grounds it actually renders on: control
            // borders and the focus ring on light/dark
            // surfaces, the chrome focus ring on chrome
            // and its hover panel, and the current-tab
            // signal edge on the panel it insets into and
            // the grounds around it.
            for foreground in ["line-strong", "focus", "signal-edge"] {
                for background in ["bg", "panel", "inset"] {
                    assert_pair(foreground, background, 3.0, &mut asserted);
                }
            }
            for background in ["chrome", "chrome-panel"] {
                assert_pair("focus-chrome", background, 3.0, &mut asserted);
            }
            assert_no_dead_colour_tokens(theme, &tokens, &asserted, THEME_CSS);
        }
    }

    fn synthetic_tokens(names: &[&str]) -> BTreeMap<String, String> {
        names
            .iter()
            .map(|name| (name.to_string(), "#000000".to_string()))
            .collect()
    }

    /// A token named by an asserted pair but consumed by no
    /// rule is dead design surface and fails: pair-list
    /// membership alone does not prove rendering.
    #[test]
    #[should_panic(
        expected = "light: --dead-probe is consumed by no rule in theme.css; wire it or drop it"
    )]
    fn dead_token_with_asserted_pair_fails() {
        let tokens = synthetic_tokens(&["bg", "dead-probe"]);
        let asserted: BTreeSet<&str> = ["bg", "dead-probe"].into_iter().collect();
        assert_no_dead_colour_tokens(
            "light",
            &tokens,
            &asserted,
            "body { background: var(--bg); }",
        );
    }

    /// A `var(--name)` mention inside a comment consumes
    /// nothing: comments are stripped before the
    /// consumption check, so a dead token named only there
    /// still fails.
    #[test]
    #[should_panic(
        expected = "light: --dead-probe is consumed by no rule in theme.css; wire it or drop it"
    )]
    fn comment_only_consumption_is_dead() {
        let tokens = synthetic_tokens(&["bg", "dead-probe"]);
        let asserted: BTreeSet<&str> = ["bg", "dead-probe"].into_iter().collect();
        assert_no_dead_colour_tokens(
            "light",
            &tokens,
            &asserted,
            "/* var(--dead-probe) */ body { background: var(--bg); }",
        );
    }

    /// The radius exemption is by exact name: `--radius-foo`
    /// is a colour token, so an unconsumed one fails like
    /// any other dead token.
    #[test]
    #[should_panic(
        expected = "light: --radius-foo is consumed by no rule in theme.css; wire it or drop it"
    )]
    fn radius_prefixed_colour_token_is_not_exempt() {
        assert!(!is_colour_token("radius"));
        assert!(!is_colour_token("radius-s"));
        assert!(is_colour_token("radius-foo"));
        let tokens = synthetic_tokens(&["bg", "radius-foo"]);
        let asserted: BTreeSet<&str> = ["bg", "radius-foo"].into_iter().collect();
        assert_no_dead_colour_tokens(
            "light",
            &tokens,
            &asserted,
            "body { background: var(--bg); }",
        );
    }

    /// A consumed token no pair names fails the pair half of
    /// the guard.
    #[test]
    #[should_panic(expected = "light: --accent renders in no asserted pair; wire it or drop it")]
    fn consumed_token_without_asserted_pair_fails() {
        let tokens = synthetic_tokens(&["accent", "bg"]);
        let asserted: BTreeSet<&str> = ["bg"].into_iter().collect();
        assert_no_dead_colour_tokens(
            "light",
            &tokens,
            &asserted,
            "body { background: var(--bg); } a { color: var(--accent); }",
        );
    }

    /// The named exemptions pass unconsumed in this sheet:
    /// `--line` (no pair either), `--success`
    /// (pair-asserted, consumed by sibling sheets), and the
    /// exact `--radius`/`--radius-s` non-colour tokens.
    #[test]
    fn named_exemptions_pass_unconsumed() {
        let tokens = synthetic_tokens(&["bg", "line", "radius", "radius-s", "success"]);
        let asserted: BTreeSet<&str> = ["bg", "success"].into_iter().collect();
        assert_no_dead_colour_tokens(
            "light",
            &tokens,
            &asserted,
            "body { background: var(--bg); }",
        );
    }

    #[test]
    #[should_panic(expected = "dark theme token --accent is not a #rrggbb colour: \"#42cd4\"")]
    fn malformed_colour_names_its_token() {
        luminance("dark", "accent", "#42cd4");
    }

    #[test]
    #[should_panic(expected = "light theme token --bg is not a #rrggbb colour: \"f7f8f7\"")]
    fn colour_without_hash_names_its_token() {
        luminance("light", "bg", "f7f8f7");
    }

    #[test]
    #[should_panic(expected = "light theme token --text is not a #rrggbb colour: \"#171a1700\"")]
    fn eight_digit_colour_names_its_token() {
        luminance("light", "text", "#171a1700");
    }

    #[test]
    fn theme_is_self_contained_system_ui() {
        assert_self_contained(THEME_CSS);
        // Brand anchors: Geeko Green is the signal on
        // chrome in both themes and the dark accent and
        // current-tab edge, darkened for the light-theme
        // edge; Turquoise Teal is the dark link and the
        // focus ring on chrome in both themes, on a
        // neutral ground with dark chrome.
        assert_eq!(tokens(true)["accent"], "#42cd42");
        assert_eq!(tokens(true)["link"], "#20caa3");
        assert_eq!(tokens(false)["signal"], "#42cd42");
        assert_eq!(tokens(true)["signal"], "#42cd42");
        assert_eq!(tokens(false)["signal-edge"], "#1c721c");
        assert_eq!(tokens(true)["signal-edge"], "#42cd42");
        assert_eq!(tokens(false)["focus-chrome"], "#20caa3");
        assert_eq!(tokens(true)["focus-chrome"], "#20caa3");
        assert_eq!(tokens(false)["chrome"], "#101410");
        assert_eq!(tokens(false)["bg"], "#f7f8f7");
        assert_eq!(tokens(false)["text"], "#171a17");
        // The theme-color constants are the two --bg tokens,
        // and the shared meta pair carries exactly them.
        assert_eq!(tokens(false)["bg"], THEME_COLOR_LIGHT);
        assert_eq!(tokens(true)["bg"], THEME_COLOR_DARK);
        let meta = theme_color_meta();
        for (scheme, colour) in [("light", THEME_COLOR_LIGHT), ("dark", THEME_COLOR_DARK)] {
            let tag = format!(
                "<meta name=\"theme-color\" media=\"(prefers-color-scheme: {scheme})\" content=\"{colour}\">"
            );
            assert_eq!(meta.matches(&tag).count(), 1, "meta pair lacks {tag}");
        }
        assert_eq!(meta.matches("theme-color").count(), 2);
        // The shared head meta is the data-URI favicon beside
        // that pair, exactly once each: every full page
        // renders it, so no page 404s /favicon.ico.
        let head = page_head_meta();
        assert_eq!(
            head.matches(r#"<link rel="icon" href="data:,">"#).count(),
            1
        );
        assert!(head.contains(&meta), "{head}");
        assert_eq!(head.matches("theme-color").count(), 2);
        // The shared skip link carries the class the sheet
        // clips until focus and points at the main landmark.
        assert_eq!(
            SKIP_LINK,
            r##"<a class="skip" href="#main">Skip to Content</a>"##
        );
        assert_rule(
            ".skip:not(:focus), .visually-hidden { position: absolute; clip-path: inset(50%);",
            "skip link clipped until focus",
        );
    }

    #[test]
    fn css_assertions_ignore_formatting_whitespace() {
        // The same rule, reformatted three ways, normalizes
        // to one string; a changed declaration does not.
        let compact = css_normalized("dt{grid-column:1;font-weight:650}");
        assert_eq!(
            compact,
            css_normalized("dt {\n  grid-column: 1;\n  font-weight: 650;\n}")
        );
        assert_eq!(
            compact,
            css_normalized("dt { grid-column:1; font-weight:650 }")
        );
        assert_ne!(compact, css_normalized("dt { grid-column: 2; }"));
        // The descendant combinator is not formatting: a
        // compound selector must not match a descendant one.
        assert_ne!(
            css_normalized("nav a { color: red; }"),
            css_normalized("nav.a { color: red; }")
        );
        assert_ne!(
            css_normalized("a [href] { color: red; }"),
            css_normalized("a[href] { color: red; }")
        );
        // !important, media queries and combinators reformat
        // freely.
        assert_eq!(
            css_normalized("[hidden] { display: none !important; }"),
            css_normalized("[hidden]{display:none!important}")
        );
        assert_eq!(
            css_normalized("@media (prefers-color-scheme: dark) { :root { --bg: #000; } }"),
            css_normalized("@media(prefers-color-scheme:dark){:root{--bg:#000}}")
        );
        assert_eq!(
            css_normalized("a + b ~ c > d { color: red; }"),
            css_normalized("a+b~c>d{color:red}")
        );
        // A mid-rule pin ending in ';' matches whether or
        // not the declaration ends the rule.
        let pin = css_normalized("dt { grid-column: 1;");
        assert!(css_normalized("dt{grid-column:1;font-weight:650}").contains(&pin));
        assert!(css_normalized("dt { grid-column: 1 }").contains(&pin));
        // Quoted strings are verbatim: a dead selector naming
        // a different attribute value does not false-match.
        assert_ne!(
            css_normalized("nav[aria-label=\"Spend  period\"] a"),
            css_normalized("nav[aria-label=\"Spend period\"] a")
        );
        // A descendant pseudo-class is not the compound one,
        // and a sheet regressed to it must not contain the
        // compound pin.
        assert_ne!(
            css_normalized("a :hover { color: red; }"),
            css_normalized("a:hover { color: red; }")
        );
        assert_ne!(
            css_normalized("a ::before { content: \"\"; }"),
            css_normalized("a::before { content: \"\"; }")
        );
        assert!(
            !css_normalized("button :hover:not(:disabled) { filter: brightness(1.08); }").contains(
                &css_normalized("button:hover:not(:disabled) { filter: brightness(1.08); }")
            )
        );
        // Declaration and media-feature colons reformat
        // freely, as do font/grid slashes and attribute
        // operators.
        assert_eq!(
            css_normalized("a { color : red; font: 1rem / 1.5 system-ui; }"),
            css_normalized("a{color:red;font:1rem/1.5 system-ui}")
        );
        assert_eq!(
            css_normalized("[lang |= \"en\"] { color: red; }"),
            css_normalized("[lang|=\"en\"]{color:red}")
        );
        // Quoted semicolons and braces are verbatim, not
        // declaration punctuation.
        assert_ne!(
            css_normalized("a::after { content: \";}\"; }"),
            css_normalized("a::after { content: \"}\"; }")
        );
        assert_ne!(
            css_normalized("a::after { content: \"x;}y\"; }"),
            css_normalized("a::after { content: \"x}y\"; }")
        );
        // Comments are dropped, apostrophes in them included;
        // calc() keeps the spaces its sum needs.
        assert_eq!(
            css_normalized("/* don't */ a { width: calc(1px + 2px); }"),
            css_normalized("a{width:calc(1px + 2px)}")
        );
        assert_ne!(
            css_normalized("a { width: calc(1px + 2px); }"),
            css_normalized("a { width: calc(1px+2px); }")
        );
        // `and(` is not a media query: the space stays.
        assert_ne!(
            css_normalized("@media screen and (min-width: 1px) { a { color: red; } }"),
            css_normalized("@media screen and(min-width:1px){a{color:red}}")
        );
    }

    #[test]
    fn token_parsing_ignores_formatting_whitespace() {
        // Compact sheet: joined declarations, no spaces in
        // the media query or around the root selectors.
        let compact = ":root{color-scheme:light dark;--bg:#f7f8f7;--text:#171a17}                       @media(prefers-color-scheme:dark){:root{--bg:#141816;--text:#e8ece8}}";
        assert_eq!(tokens_from(compact, false)["bg"], "#f7f8f7");
        assert_eq!(tokens_from(compact, false)["text"], "#171a17");
        assert_eq!(tokens_from(compact, true)["bg"], "#141816");
        assert_eq!(tokens_from(compact, true)["text"], "#e8ece8");
        // The laid-out sheet parses to the same tokens.
        assert_eq!(tokens(false)["bg"], tokens_from(compact, false)["bg"]);
        assert_eq!(tokens(true)["bg"], tokens_from(compact, true)["bg"]);
        // A comment naming the dark query classifies nothing.
        let commented = format!("/* prefers-color-scheme: dark */ {compact}");
        assert_eq!(tokens_from(&commented, false)["bg"], "#f7f8f7");
        assert_eq!(tokens_from(&commented, true)["bg"], "#141816");
    }

    #[test]
    fn comment_stripping_is_string_aware() {
        // A comment opener inside a quoted string is string
        // content, not a comment: the rule after it (and the
        // string itself) survives stripping.
        assert_eq!(
            strip_comments(r#"a { content: "/*"; } /* real */ b { color: red; }"#),
            r#"a { content: "/*"; }  b { color: red; }"#
        );
        assert_eq!(
            strip_comments("a { content: '/* not a comment */'; }"),
            "a { content: '/* not a comment */'; }"
        );
        // An escaped quote does not end the string, so the
        // comment-shaped text after it stays string content.
        assert_eq!(
            strip_comments(r#"a { content: "\" /* still string */"; } /* gone */"#),
            r#"a { content: "\" /* still string */"; } "#
        );
        // A quote inside a comment opens no string.
        assert_eq!(
            strip_comments("/* \"don't */ a { color: red; }"),
            " a { color: red; }"
        );
        // An unterminated comment drops the rest; an
        // unterminated string is kept verbatim.
        assert_eq!(
            strip_comments("a { color: red; } /* tail"),
            "a { color: red; } "
        );
        assert_eq!(
            strip_comments(r#"a { content: "/* tail; }"#),
            r#"a { content: "/* tail; }"#
        );
    }

    #[test]
    fn hidden_placeholder_and_table_rules_are_pinned() {
        // label{display:block} must not override [hidden]:
        // the scope page toggles labels via .hidden.
        assert_rule(
            "[hidden] { display: none !important; }",
            "sheet must restore [hidden] over display rules",
        );
        // Browser-default placeholder grey fails AA on the
        // dark panel; placeholders are --muted at full opacity.
        assert_rule(
            "::placeholder { color: var(--muted); opacity: 1; }",
            "placeholder must use the muted token at opacity 1",
        );
        // The queue table's striped class is live, and narrow
        // (two-column) tables opt out of the wide-table
        // min-width instead of scrolling on mobile.
        assert_rule(
            ".striped tbody tr:nth-child(even)",
            "striped queue rows need a stripe rule",
        );
        assert_rule(
            ".overflow-auto table.narrow { min-width: 0; }",
            "narrow tables must opt out of the wide min-width",
        );
        // Collapse ignores border-radius: the rounded table
        // panel needs separate borders at zero spacing, its
        // border and radius pinned with the rule, and all
        // four corner cells curved to match. The corner
        // selectors name the row sections, not the table's
        // first/last child, so a caption or colgroup before
        // the sections cannot steal a corner; the :has
        // guards pick the first/last section that exists
        // (thead over tbody over tfoot at the top, tfoot
        // over tbody over thead at the bottom).
        assert_rule(
            "table { border-collapse: separate; border-spacing: 0; width: 100%; background: var(--panel); border: 1px solid var(--line); border-radius: var(--radius); overflow: hidden; }",
            "table panel rounding needs separate borders, border and radius",
        );
        assert!(
            !css_normalized(THEME_CSS).contains("border-collapse:collapse"),
            "collapsed borders would square off the table panel"
        );
        // Each corner is two rules: the supported selector
        // alone, then the :has guards alone, so a browser
        // without :has() discards only the guards and keeps
        // the plain corner (and the rest of the sheet).
        for (rule, corner) in [
            (
                "table > thead:first-of-type > tr:first-child > :first-child { border-top-left-radius: calc(var(--radius) - 1px); }",
                "top-left",
            ),
            (
                "table:not(:has(> thead)) > tbody:first-of-type > tr:first-child > :first-child, table:not(:has(> thead, > tbody)) > tfoot:first-of-type > tr:first-child > :first-child { border-top-left-radius: calc(var(--radius) - 1px); }",
                "top-left guarded",
            ),
            (
                "table > thead:first-of-type > tr:first-child > :last-child { border-top-right-radius: calc(var(--radius) - 1px); }",
                "top-right",
            ),
            (
                "table:not(:has(> thead)) > tbody:first-of-type > tr:first-child > :last-child, table:not(:has(> thead, > tbody)) > tfoot:first-of-type > tr:first-child > :last-child { border-top-right-radius: calc(var(--radius) - 1px); }",
                "top-right guarded",
            ),
            (
                "table > tfoot:last-of-type > tr:last-child > :first-child { border-bottom-left-radius: calc(var(--radius) - 1px); }",
                "bottom-left",
            ),
            (
                "table:not(:has(> tfoot)) > tbody:last-of-type > tr:last-child > :first-child, table:not(:has(> tfoot, > tbody)) > thead:last-of-type > tr:last-child > :first-child { border-bottom-left-radius: calc(var(--radius) - 1px); }",
                "bottom-left guarded",
            ),
            (
                "table > tfoot:last-of-type > tr:last-child > :last-child { border-bottom-right-radius: calc(var(--radius) - 1px); }",
                "bottom-right",
            ),
            (
                "table:not(:has(> tfoot)) > tbody:last-of-type > tr:last-child > :last-child, table:not(:has(> tfoot, > tbody)) > thead:last-of-type > tr:last-child > :last-child { border-bottom-right-radius: calc(var(--radius) - 1px); }",
                "bottom-right guarded",
            ),
        ] {
            assert_rule(
                rule,
                &format!("{corner} corner cell must curve with the table panel"),
            );
        }
        // A wide pre in a scroll container sizes to its
        // content (at least the container), so its
        // background/border cover the scrolled-to line.
        assert_rule(
            ".overflow-auto > pre { overflow: visible; max-width: none; width: max-content; min-width: 100%; }",
            "wide pre must size to content inside its scroller",
        );
    }

    #[test]
    fn definition_lists_and_current_links_keep_their_columns_and_style() {
        // A term can carry several descriptions (the scope
        // page's override reasons: one package, many reasons).
        // Explicit column placement keeps every description in
        // the description column and every term in the term
        // column, whatever the counts per term.
        assert_rule(
            "dt { grid-column: 1;",
            "terms must be placed in the first grid column",
        );
        assert_rule(
            "dd { grid-column: 2;",
            "descriptions must be placed in the second grid column",
        );
        // The term track is bounded and both columns wrap:
        // an unbroken package name in the scope reasons
        // must not push descriptions out of a narrow
        // viewport, and an unbroken description wraps too.
        assert_rule(
            "dl { display: grid; gap: 4px 16px; grid-template-columns: minmax(0, min(16rem, 40%)) minmax(0, 1fr);",
            "term column must be bounded, description column shrinkable",
        );
        assert_rule(
            "dt { grid-column: 1; font-weight: 650; min-width: 0; overflow-wrap: anywhere; }",
            "terms must wrap inside the bounded column",
        );
        assert_rule(
            "dd { grid-column: 2; margin: 0; color: var(--muted); white-space: pre-wrap; min-width: 0; overflow-wrap: anywhere; }",
            "descriptions must wrap inside their column",
        );
        // Touch targets keep the 44px minimum the dashboard
        // browser check asserts for the Request check button:
        // at 14px/1.5 the line plus padding and border is
        // 39px, so the minimum, not the padding, carries it.
        // The nav/summary links share the minimum; the
        // checkbox/radio exception below is the only smaller
        // control, sized by its label.
        assert_rule(
            "input, select, button, textarea { font: inherit; color: inherit; background: var(--panel); min-height: 44px;",
            "form controls must keep the 44px touch-target minimum",
        );
        assert_rule(
            "nav a { display: inline-flex; align-items: center; gap: 8px; min-height: 44px;",
            "nav and summary links must keep the 44px touch-target minimum",
        );
        assert_rule(
            "summary { cursor: pointer; touch-action: manipulation; color: var(--link); min-height: 44px;",
            "summary disclosure must keep the 44px touch-target minimum",
        );
        // The generic input padding must not shrink the
        // fixed-size checkbox/radio controls.
        assert_rule(
            "input[type=\"checkbox\"], input[type=\"radio\"] { width: 20px; height: 20px; min-height: 0; padding: 0;",
            "checkbox/radio controls carry no generic input padding",
        );
        // The nav link rules outrank a bare [aria-current]
        // selector, so the current-link rule names the nav
        // context (and the plain spend-period link) at
        // matching-or-higher specificity.
        for selector in [
            "nav a[aria-current=\"page\"]",
            "nav a[aria-current=\"true\"]",
            "a[aria-current=\"true\"]",
        ] {
            assert_rule(selector, "current-link rule must cover its contexts");
        }
    }

    #[test]
    fn disabled_and_busy_controls_are_distinct() {
        // Hover/active feedback is for controls that can be
        // used: a disabled control must not light up.
        assert_rule(
            "button:hover:not(:disabled) { filter: brightness(1.08); }",
            "hover feedback must skip disabled buttons",
        );
        assert_rule(
            "button:active:not(:disabled) { filter: brightness(.95); }",
            "active feedback must skip disabled buttons",
        );
        // Pressed must read distinct from hover: at equal
        // specificity the active rule has to follow hover, or
        // a hovered press keeps the hover brightness.
        let sheet = css_normalized(THEME_CSS);
        let hover_at = sheet
            .find(&css_normalized(
                "button:hover:not(:disabled) { filter: brightness(1.08); }",
            ))
            .expect("hover rule");
        let pressed_at = sheet
            .find(&css_normalized(
                "button:active:not(:disabled) { filter: brightness(.95); }",
            ))
            .expect("pressed rule");
        assert!(
            pressed_at > hover_at,
            "pressed rule must follow hover at equal specificity"
        );
        // Plain disabled means unavailable, not working: the
        // wait cursor belongs to aria-busy alone.
        assert_rule(
            "button:disabled { opacity: .65; cursor: not-allowed; }",
            "disabled buttons must not claim to be busy",
        );
        assert_rule(
            "[aria-busy=\"true\"]:disabled, [aria-busy=\"true\"] :disabled { cursor: wait; }",
            "busy controls carry the wait cursor",
        );
        let sheet = css_normalized(THEME_CSS);
        for unguarded in [
            "button:hover {",
            "button:hover,",
            "button:hover:not(.",
            "button:hover::",
            "button:hover>",
            "button:active {",
            "button:active,",
            "button:active:not(.",
            "button:active::",
            "button:active>",
        ] {
            assert!(
                !sheet.contains(&css_normalized(unguarded)),
                "no unguarded button hover/active rule: {unguarded}"
            );
        }
        assert_eq!(
            sheet.matches("cursor:wait").count(),
            1,
            "wait cursor only under aria-busy"
        );
    }

    #[test]
    fn chrome_buttons_and_badge_rules_are_pinned() {
        // The chrome header, its focus ring on the chrome
        // ground, and the mark cut-out in chrome.
        assert_rule(
            "header#top { background: var(--chrome); color: var(--chrome-text);",
            "site header must sit on the chrome ground",
        );
        assert_rule(
            "header#top :focus-visible { outline-color: var(--focus-chrome); }",
            "focus inside the header needs the chrome-ground ring",
        );
        assert_rule(
            "header#top svg circle { fill: var(--chrome); }",
            "brand mark eyes are cut out in chrome, not page bg",
        );
        assert_rule(
            "box-shadow: inset 0 -2px 0 var(--signal-edge);",
            "current-tab edge uses the ground-split signal token",
        );
        // Button hierarchy: submit (incl. typeless implicit
        // submit) primary, plain ghost, bulk decline/dismiss
        // and the prepared dismiss form danger-outline.
        assert_rule(
            "button[type=\"submit\"], button:not([type]) { background: var(--accent); color: var(--on-accent);",
            "submit and implicit-submit buttons are primary",
        );
        assert_rule(
            "button { background: var(--panel); color: var(--text);",
            "plain buttons are ghost",
        );
        assert_rule(
            "button[data-bulk-decision=\"declined\"], button[data-bulk-decision=\"dismissed\"] { background: var(--panel); color: var(--danger); border-color: var(--danger); }",
            "decline/dismiss decisions are danger-outline",
        );
        // The :has form selector stands alone: mixed into
        // the list above, a browser without :has() would
        // discard the bulk styling with it.
        assert_rule(
            "form:has(> input[name=\"action\"][value=\"dismiss\"]) button[type=\"submit\"] { background: var(--panel); color: var(--danger); border-color: var(--danger); }",
            "prepared dismiss form is danger-outline",
        );
        // Headerless tables draw no double top rule: the
        // first row border is suppressed without a thead,
        // captioned or not (the caption sits outside the
        // table border, so the row still abuts it).
        assert_rule(
            "table:not(:has(> thead)) > tbody:first-of-type > tr:first-child > *, table:not(:has(> thead, > tbody)) > tfoot:first-of-type > tr:first-child > * { border-top: 0; }",
            "headerless first row has no double top border",
        );
        // The neutral status pill, and no dead variant
        // tokens or dead header selectors beside it.
        assert_rule(
            ".badge { display: inline-block;",
            "status pill rule must exist",
        );
        assert_rule(
            "background: var(--pill-grey-bg); color: var(--pill-grey-text);",
            "status pill uses the neutral pair",
        );
        assert_no_dead_selectors(THEME_CSS);
    }

    #[test]
    fn nav_rules_cover_every_section_nav() {
        // Section navs (Queue sections, System sections, ...)
        // carry their own aria-labels; the nav rules must
        // cover navs as a class, not enumerate labels, or a
        // section nav renders as a numbered list.
        assert_rule(
            "nav ol { display: flex; flex-wrap: wrap; gap: 4px 8px;",
            "every nav list must lay out as a tab row",
        );
        assert_rule(
            "nav a { display: inline-flex; align-items: center; gap: 8px; min-height: 44px;",
            "every nav link must keep the tab pill and touch target",
        );
        assert_rule(
            "nav a[aria-current=\"true\"]",
            "current-link rule must cover section navs",
        );
        // A header-only sheet must not satisfy any of the
        // checks above: `header nav ol` contains `nav ol`
        // as a substring but styles no section nav.
        let header_only = "header nav ol { display: flex; flex-wrap: wrap; gap: 4px 8px; } \
            header nav a { display: inline-flex; align-items: center; gap: 8px; min-height: 44px; } \
            header nav a[aria-current=\"true\"] { color: red; }";
        for rule in [
            "nav ol { display: flex; flex-wrap: wrap; gap: 4px 8px;",
            "nav a { display: inline-flex; align-items: center; gap: 8px; min-height: 44px;",
            "nav a[aria-current=\"true\"]",
        ] {
            assert!(
                !rule_present(header_only, rule),
                "header-only rule must not satisfy {rule}"
            );
        }
        // The same selectors in a list or after another
        // rule are complete selectors and do satisfy it.
        assert!(rule_present(
            "header nav, nav ol { display: flex; }",
            "nav ol { display: flex;"
        ));
        assert!(rule_present(
            "p { color: red; } nav ol { display: flex; }",
            "nav ol { display: flex;"
        ));
        // A descendant or pseudo variant of the pinned
        // selector is not the pinned rule either.
        for variant in [
            "nav a[aria-current=\"true\"] span { color: red; }",
            "nav a[aria-current=\"true\"]:hover { color: red; }",
        ] {
            assert!(
                !rule_present(variant, "nav a[aria-current=\"true\"]"),
                "variant must not satisfy the current-link pin: {variant}"
            );
        }
        assert!(!rule_present("nav ol { display: flex; }", ""));
    }

    #[test]
    fn has_selectors_never_share_a_selector_list() {
        assert_has_selectors_stand_alone(THEME_CSS);
    }

    /// A comment naming an external reference or a retired
    /// token/selector is prose, not a rule: both scans run
    /// on the comment-stripped sheet and pass it, while the
    /// same text as a real rule still fails (below).
    #[test]
    fn comment_mentions_are_not_references_or_rules() {
        assert_self_contained(
            "/* no url( or https:// or @import here */ \
             body { font-family: system-ui; }",
        );
        assert_no_dead_selectors(
            "/* --pill-green and header#top small retired */ \
             body { color: red; }",
        );
    }

    #[test]
    #[should_panic(expected = "theme sheet must not reference url(")]
    fn real_external_reference_fails() {
        assert_self_contained("body { font-family: system-ui; background: url(x); }");
    }

    #[test]
    #[should_panic(expected = "dead token/selector must stay dropped: --pill-green")]
    fn real_dead_selector_fails() {
        assert_no_dead_selectors(":root { --pill-green: #000; }");
    }
}
