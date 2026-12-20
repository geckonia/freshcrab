//! The one design-token sheet every HTML surface inlines:
//! dashboard, item, activity, scope, spend, the 404 pages and
//! the daemon-unreachable page render the same
//! vendored CSS, so the UI is self-contained (no CDN, no
//! webfont) and light/dark come from one token set.

/// Tokens + classless base, inlined in a `<style>` element by
/// every page renderer. The login screen, when it lands, uses
/// this sheet too rather than starting a third theme.
pub const THEME_CSS: &str = include_str!("theme.css");

#[cfg(test)]
mod tests {
    use super::THEME_CSS;
    use std::collections::BTreeMap;

    /// The `--name: #rrggbb` tokens of one `:root` block: the
    /// light block is the first, the dark block the one inside
    /// the `prefers-color-scheme: dark` media query.
    fn tokens(dark: bool) -> BTreeMap<String, String> {
        let block = if dark {
            let media = THEME_CSS
                .find("prefers-color-scheme: dark")
                .expect("dark token block");
            &THEME_CSS[media..]
        } else {
            THEME_CSS
        };
        let start = block.find(":root {").expect("root block") + ":root {".len();
        let end = block[start..].find('}').expect("root block end") + start;
        block[start..end]
            .lines()
            .filter_map(|line| line.trim().strip_prefix("--"))
            .filter_map(|line| line.split_once(':'))
            .map(|(name, value)| {
                (
                    name.trim().to_string(),
                    value.trim().trim_end_matches(';').to_string(),
                )
            })
            .collect()
    }

    fn luminance(hex: &str) -> f64 {
        let channel = |i: usize| {
            let value = u8::from_str_radix(&hex[i..i + 2], 16).expect("hex token") as f64 / 255.0;
            if value <= 0.03928 {
                value / 12.92
            } else {
                ((value + 0.055) / 1.055).powf(2.4)
            }
        };
        0.2126 * channel(1) + 0.7152 * channel(3) + 0.0722 * channel(5)
    }

    fn contrast(foreground: &str, background: &str) -> f64 {
        let (a, b) = (luminance(foreground), luminance(background));
        let (hi, lo) = if a >= b { (a, b) } else { (b, a) };
        (hi + 0.05) / (lo + 0.05)
    }

    #[test]
    fn text_token_pairs_clear_wcag_aa_in_both_themes() {
        for dark in [false, true] {
            let theme = if dark { "dark" } else { "light" };
            let tokens = tokens(dark);
            let token = |name: &str| {
                tokens
                    .get(name)
                    .unwrap_or_else(|| panic!("{theme} theme lacks --{name}"))
                    .as_str()
            };
            // Every foreground that carries text, on every
            // surface it can sit on. Placeholder text is
            // --muted at opacity 1 (pinned below), so the
            // muted/panel pair here is its contrast pair.
            for foreground in [
                "text", "muted", "accent", "link", "success", "warning", "danger",
            ] {
                for background in ["bg", "panel", "inset"] {
                    let ratio = contrast(token(foreground), token(background));
                    assert!(
                        ratio >= 4.5,
                        "{theme}: --{foreground} on --{background} is {ratio:.2}:1, below 4.5:1"
                    );
                }
            }
            // Filled-button text and highlighted warning text.
            for (foreground, background) in [
                ("on-accent", "accent"),
                ("text", "mark-bg"),
                ("warning", "mark-bg"),
            ] {
                let ratio = contrast(token(foreground), token(background));
                assert!(
                    ratio >= 4.5,
                    "{theme}: --{foreground} on --{background} is {ratio:.2}:1, below 4.5:1"
                );
            }
            // Control borders are non-text UI: WCAG 3:1.
            for background in ["bg", "panel"] {
                let ratio = contrast(token("line-strong"), token(background));
                assert!(
                    ratio >= 3.0,
                    "{theme}: --line-strong on --{background} is {ratio:.2}:1, below 3:1"
                );
            }
        }
    }

    #[test]
    fn theme_is_self_contained_system_ui() {
        assert!(THEME_CSS.contains("system-ui"));
        for external in ["http://", "https://", "@import", "url(", "@font-face"] {
            assert!(
                !THEME_CSS.contains(external),
                "theme sheet must not reference {external}"
            );
        }
        // Brand anchors: Geeko Green dark accent, Bagel Beige
        // light background, Maple Maroon light text.
        assert_eq!(tokens(true)["accent"], "#42cd42");
        assert_eq!(tokens(true)["link"], "#20caa3");
        assert_eq!(tokens(false)["bg"], "#fff8ee");
        assert_eq!(tokens(false)["text"], "#301a14");
    }

    #[test]
    fn hidden_placeholder_and_table_rules_are_pinned() {
        // label{display:block} must not override [hidden]:
        // the scope page toggles labels via .hidden.
        assert!(
            THEME_CSS.contains("[hidden] { display: none !important; }"),
            "sheet must restore [hidden] over display rules"
        );
        // Browser-default placeholder grey fails AA on the
        // dark panel; placeholders are --muted at full opacity.
        assert!(
            THEME_CSS.contains("::placeholder { color: var(--muted); opacity: 1; }"),
            "placeholder must use the muted token at opacity 1"
        );
        // The queue table's striped class is live, and narrow
        // (two-column) tables opt out of the wide-table
        // min-width instead of scrolling on mobile.
        assert!(
            THEME_CSS.contains(".striped tbody tr:nth-child(even)"),
            "striped queue rows need a stripe rule"
        );
        assert!(
            THEME_CSS.contains(".overflow-auto table.narrow { min-width: 0; }"),
            "narrow tables must opt out of the wide min-width"
        );
    }

    #[test]
    fn definition_lists_and_current_links_keep_their_columns_and_style() {
        // A term can carry several descriptions (the scope
        // page's override reasons: one package, many reasons).
        // Explicit column placement keeps every description in
        // the description column and every term in the term
        // column, whatever the counts per term.
        assert!(
            THEME_CSS.contains("dt { grid-column: 1;"),
            "terms must be placed in the first grid column"
        );
        assert!(
            THEME_CSS.contains("dd { grid-column: 2;"),
            "descriptions must be placed in the second grid column"
        );
        // The Dashboard and summary link rules outrank a bare
        // [aria-current] selector, so the current-link rule
        // names those contexts (and the plain spend-period
        // link) at matching-or-higher specificity.
        for selector in [
            "header nav a[aria-current=\"page\"]",
            "nav[aria-label=\"Dashboard\"] a[aria-current=\"page\"]",
            "#summary a[aria-current=\"true\"]",
            "a[aria-current=\"true\"]",
        ] {
            assert!(
                THEME_CSS.contains(selector),
                "current-link rule must cover {selector}"
            );
        }
    }
}
