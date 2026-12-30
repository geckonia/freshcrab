//! Comment-size guard: blocks stay concise at normal width.
//! Caps are line width, block lines and block words together, so
//! widening lines cannot cheat the line cap. Standalone `//` and
//! `/* */` comments, trailing `//`/`/* */` comments and `#[doc = ".."]`
//! text form blocks, merged across blank lines, so splitting an
//! essay with a blank line, or moving it right of code, does not
//! reset the cap.
//! Doc comments in `src/cli.rs` are exempt from width only: they
//! are clap help text, where wrapping changes the short help.
//! The line and word caps still bind them.

use std::path::{Path, PathBuf};

const MAX_WIDTH: usize = 100;
const MAX_LINES: usize = 40;
const MAX_WORDS: usize = 300;

fn files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).expect("read dir") {
        let path = entry.expect("entry").path();
        if path.is_dir() && path.file_name().is_some_and(|n| n != "target") {
            files(&path, out);
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            out.push(path);
        }
    }
}

fn comment_words(line: &str) -> usize {
    line.trim_start()
        .trim_start_matches('/')
        .trim_start_matches(['!', '/', '*'])
        .trim_end_matches('/')
        .trim_end_matches('*')
        .split_whitespace()
        .count()
}

/// String state carried across lines, so `//` inside a multiline
/// or raw string is never read as a comment.
#[derive(Clone, Copy, PartialEq)]
enum Scan {
    Code,
    Str,
    Raw(usize),
    Block(usize),
}

/// The trailing comment on a code line, if any (`//` or `/* */`),
/// updating the string/block state for the next line. A line that
/// starts inside a block comment is comment text whole.
fn trailing_comment<'a>(line: &'a str, state: &mut Scan) -> Option<&'a str> {
    let bytes = line.as_bytes();
    let mut i = 0;
    let mut comment_start = match *state {
        Scan::Block(_) => Some(0),
        _ => None,
    };
    while i < bytes.len() {
        match *state {
            Scan::Str => {
                if bytes[i] == b'\\' {
                    i += 1;
                } else if bytes[i] == b'"' {
                    *state = Scan::Code;
                }
                i += 1;
            }
            Scan::Raw(hashes) => {
                if bytes[i] == b'"'
                    && bytes[i + 1..].iter().take(hashes).all(|b| *b == b'#')
                    && bytes.get(i + hashes).is_some()
                {
                    *state = Scan::Code;
                    i += hashes;
                }
                i += 1;
            }
            Scan::Block(depth) => {
                if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*') {
                    *state = Scan::Block(depth + 1);
                    i += 1;
                } else if bytes[i] == b'*' && bytes.get(i + 1) == Some(&b'/') {
                    *state = if depth == 1 {
                        Scan::Code
                    } else {
                        Scan::Block(depth - 1)
                    };
                    i += 1;
                }
                i += 1;
            }
            Scan::Code => match bytes[i] {
                b'"' => {
                    *state = Scan::Str;
                    i += 1;
                }
                b'r' if bytes.get(i + 1) == Some(&b'"')
                    || (bytes.get(i + 1) == Some(&b'#')
                        && bytes[i + 1..].iter().take_while(|b| **b == b'#').count() > 0
                        && bytes.get(
                            i + 1 + bytes[i + 1..].iter().take_while(|b| **b == b'#').count(),
                        ) == Some(&b'"')) =>
                {
                    let hashes = bytes[i + 1..].iter().take_while(|b| **b == b'#').count();
                    *state = Scan::Raw(hashes);
                    i += hashes + 2;
                }
                b'\'' if i + 2 < bytes.len() && bytes[i + 2] == b'\'' => i += 3,
                b'/' if bytes.get(i + 1) == Some(&b'/') => {
                    return Some(&line[comment_start.unwrap_or(i)..]);
                }
                b'/' if bytes.get(i + 1) == Some(&b'*') => {
                    if comment_start.is_none() {
                        comment_start = Some(i);
                    }
                    *state = Scan::Block(1);
                    i += 2;
                }
                _ => i += 1,
            },
        }
    }
    comment_start.map(|start| &line[start..])
}

/// The text of a doc attribute line, if any: `#[doc = ".."]`,
/// `#![doc = ".."]`, raw-string and `cfg_attr` spellings included.
fn doc_attribute(line: &str) -> Option<&str> {
    let trimmed = line.trim_start();
    if !trimmed.starts_with("#[") && !trimmed.starts_with("#![") {
        return None;
    }
    let doc = trimmed.match_indices("doc").find_map(|(at, _)| {
        let before_ok = at == 0
            || !trimmed.as_bytes()[at - 1].is_ascii_alphanumeric()
                && trimmed.as_bytes()[at - 1] != b'_';
        let after = trimmed.as_bytes().get(at + 3);
        let after_ok = after.is_none_or(|b| !b.is_ascii_alphanumeric() && *b != b'_');
        (before_ok && after_ok).then_some(at)
    })?;
    let rest = trimmed[doc + 3..]
        .trim_start()
        .strip_prefix('=')?
        .trim_start();
    let rest = rest.strip_prefix('r').unwrap_or(rest);
    let rest = rest.trim_start_matches('#');
    rest.strip_prefix('"')
}

fn violations(path: &Path, text: &str) -> Vec<String> {
    let cli_help =
        path.ends_with("src/cli.rs") && !path.components().any(|c| c.as_os_str() == "crates");
    let mut bad = Vec::new();
    let mut block: Vec<(usize, &str, &str)> = Vec::new();
    let check = |block: &[(usize, &str, &str)], bad: &mut Vec<String>| {
        if block.is_empty() {
            return;
        }
        let start = block[0].0;
        if block.len() > MAX_LINES {
            bad.push(format!("{}:{start} {} lines", path.display(), block.len()));
        }
        let words: usize = block.iter().map(|(_, _, text)| comment_words(text)).sum();
        if words > MAX_WORDS {
            bad.push(format!("{}:{start} {words} words", path.display()));
        }
        for (number, line, _) in block {
            let trimmed = line.trim_start();
            let exempt = cli_help && trimmed.starts_with("///") && !trimmed.starts_with("////");
            let width = line.chars().count();
            if !exempt && width > MAX_WIDTH {
                bad.push(format!("{}:{number} width {width}", path.display()));
            }
        }
    };
    let mut scan = Scan::Code;
    for (index, line) in text.lines().enumerate() {
        let trimmed = line.trim_start();
        if scan == Scan::Code && trimmed.starts_with("//") {
            block.push((index + 1, line, line));
        } else if scan == Scan::Code
            && let Some(text) = doc_attribute(line)
        {
            block.push((index + 1, line, text));
            // Keep string/block state current for what follows the
            // attribute on the same line.
            let _ = trailing_comment(line, &mut scan);
        } else if let Some(text) = trailing_comment(line, &mut scan) {
            block.push((index + 1, line, text));
        } else if line.trim().is_empty() && !block.is_empty() {
            // Blank lines do not split a block.
            continue;
        } else {
            check(&block, &mut bad);
            block.clear();
        }
    }
    check(&block, &mut bad);
    bad
}

#[test]
fn comment_blocks_stay_concise() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut all = Vec::new();
    for dir in ["src", "crates", "tests"] {
        files(&root.join(dir), &mut all);
    }
    let mut bad = Vec::new();
    for path in all {
        let text = std::fs::read_to_string(&path).expect("read file");
        bad.extend(violations(&path, &text));
    }
    assert!(bad.is_empty(), "oversized comment blocks: {bad:?}");
}

#[test]
fn guard_rejects_wide_long_and_wordy_blocks() {
    let path = Path::new("src/example.rs");
    let wide = format!("// {}\n", "word ".repeat(30));
    assert!(!violations(path, &wide).is_empty(), "wide line passes");
    let long = "// short\n".repeat(MAX_LINES + 1);
    assert!(!violations(path, &long).is_empty(), "long block passes");
    let wordy = format!("// {}\n", "word ".repeat(16)).repeat(20);
    assert!(!violations(path, &wordy).is_empty(), "wordy block passes");
    let split = format!("{}\n{}", "// short\n".repeat(25), "// short\n".repeat(25));
    assert!(!violations(path, &split).is_empty(), "split block passes");
    let block_comment = format!("/*\n{}*/\n", " short\n".repeat(MAX_LINES + 1));
    assert!(
        !violations(path, &block_comment).is_empty(),
        "block comment passes"
    );
    let nested_comment = format!("/* /*\n{}*/\n*/\n", " short\n".repeat(MAX_LINES + 1));
    assert!(
        !violations(path, &nested_comment).is_empty(),
        "nested block comment passes"
    );
    let trailing_wide = format!("let x = 1; // {}\n", "word ".repeat(30));
    assert!(
        !violations(path, &trailing_wide).is_empty(),
        "wide trailing comment passes"
    );
    let trailing_essay = format!("let x = 1; // {}\n", "word ".repeat(10)).repeat(41);
    assert!(
        !violations(path, &trailing_essay).is_empty(),
        "trailing essay passes"
    );
    let doc_attr = format!("#[doc = \"{}\"]\nfn example() {{}}\n", "word ".repeat(30));
    assert!(
        !violations(path, &doc_attr).is_empty(),
        "wide doc attribute passes"
    );
    let trailing_block = format!("let x = 1; /* {} */\n", "word ".repeat(30));
    assert!(
        !violations(path, &trailing_block).is_empty(),
        "wide trailing block comment passes"
    );
    let block_essay = format!("let x = 1; /*\n{}*/\n", " word\n".repeat(41));
    assert!(
        !violations(path, &block_essay).is_empty(),
        "trailing block essay passes"
    );
    let quoted_block = format!(
        "let x = 1; /* \" */ let y = 2;\nlet z = 3; // {}\n",
        "word ".repeat(30)
    );
    assert!(
        !violations(path, &quoted_block).is_empty(),
        "quote in block comment disables guard"
    );
    let inner_doc = format!("#![doc = \"{}\"]\n", "word ".repeat(30));
    assert!(
        !violations(path, &inner_doc).is_empty(),
        "wide inner doc attribute passes"
    );
    let url = "let u = \"https://example.com/a//b\";\n";
    assert!(violations(path, url).is_empty(), "url string flagged");
    let concise = "// One invariant, stated once.\nfn example() {}\n";
    assert!(violations(path, concise).is_empty(), "concise block fails");
}

#[test]
fn cli_help_is_width_exempt_but_not_word_exempt() {
    let path = Path::new("src/cli.rs");
    let wide = format!("/// {}\n", "word ".repeat(30));
    assert!(violations(path, &wide).is_empty(), "cli help width fails");
    let plain = format!("// {}\n", "word ".repeat(30));
    assert!(
        !violations(path, &plain).is_empty(),
        "cli plain wide passes"
    );
    let wordy = format!("/// {}\n", "word ".repeat(16)).repeat(20);
    assert!(!violations(path, &wordy).is_empty(), "cli wordy passes");
    let four = format!("//// {}\n", "word ".repeat(30));
    assert!(!violations(path, &four).is_empty(), "cli //// exempt");
    let nested = Path::new("crates/example/src/cli.rs");
    assert!(!violations(nested, &wide).is_empty(), "nested cli exempt");
}
