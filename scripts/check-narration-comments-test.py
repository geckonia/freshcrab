#!/usr/bin/env python3
"""Tests for check-narration-comments.py. Local fixtures only."""

import os
import subprocess
import sys
import tempfile

SCRIPT = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                      "check-narration-comments.py")


def diff(path, added, removed=(), context=()):
    lines = [
        f"diff --git a/{path} b/{path}",
        f"--- a/{path}",
        f"+++ b/{path}",
        f"@@ -1,{len(removed) + len(context)} "
        f"+1,{len(added) + len(context)} @@",
    ]
    lines += [f"-{line}" for line in removed]
    lines += [f" {line}" for line in context]
    lines += [f"+{line}" for line in added]
    return "\n".join(lines) + "\n"


def diff_lines(path, rows):
    # rows: (prefix, text) with prefix "+", " ", or "-".
    old = sum(1 for prefix, _ in rows if prefix in " -")
    new = sum(1 for prefix, _ in rows if prefix in " +")
    lines = [
        f"diff --git a/{path} b/{path}",
        f"--- a/{path}",
        f"+++ b/{path}",
        f"@@ -1,{old} +1,{new} @@",
    ]
    lines += [f"{prefix}{text}" for prefix, text in rows]
    return "\n".join(lines) + "\n"


def run_stdin(text):
    return subprocess.run(
        [sys.executable, SCRIPT, "--stdin"], input=text,
        capture_output=True, text=True, check=False,
    )


def expect(name, result, code):
    if result.returncode != code:
        print(f"{name}: expected exit {code}, got {result.returncode}\n"
              f"stdout: {result.stdout}\nstderr: {result.stderr}",
              file=sys.stderr)
        sys.exit(1)


def flagged(name, path, added, **kwargs):
    expect(name, run_stdin(diff(path, added, **kwargs)), 1)


def clean(name, path, added, **kwargs):
    expect(name, run_stdin(diff(path, added, **kwargs)), 0)


def main():
    # Narration in added comments fails, in every comment syntax
    # the tree uses.
    flagged("red on purpose", "src/lib.rs",
            ["// Red on purpose: the crate is not out yet."])
    flagged("stays red", "src/lib.rs",
            ["/// This stays red until geectl 0.4.1 is published."])
    flagged("until lands", "config.yaml",
            ["# Leap target here until the watcher lands."])
    flagged("until published", "contrib/quadlet/Containerfile",
            ["# Lives here until the daemon image is published."])
    flagged("interim", "Dockerfile",
            ["# An interim pin from the git tree."])
    flagged("for now", "scripts/tool.py",
            ["# Skip the check for now."])
    flagged("temporary workaround", "src/lib.rs",
            ["/* A temporary workaround for the parser. */"])
    flagged("workaround", "src/lib.rs",
            ["// Pins the shape this workaround corrects."])
    flagged("trailing comment", "src/lib.rs",
            ["let pin = 1; // Remove this once upstream is merged."])
    flagged("this PR", "scripts/tool.sh",
            ["# This PR wires the new flag."])
    flagged("pr reference", "src/lib.rs",
            ["// Added in PR #846 for the pin bump."])
    flagged("html comment", "templates/page.html",
            ["<!-- Keep the old markup for now. -->"])
    flagged("css comment", "assets/site.css",
            ["/* Interim colours. */"])
    flagged("unit comment", "contrib/freshcrab.service",
            ["# Stopgap unit until the image is published."])
    flagged("doc comment", "src/lib.rs",
            ["//! The gate turns green once the fix is merged."])
    # Narration split over consecutive comment lines fails: the
    # joined comment carries the pattern.
    flagged("split lines", "src/lib.rs", [
        "// The pin holds until the crate",
        "// is published on crates.io.",
    ])
    flagged("dockerfile variant", "Dockerfile.dev",
            ["# Interim image."])
    # Split literal phrases: the delimiter on the next line
    # does not break the phrase, in each comment syntax.
    flagged("split literal slash", "src/lib.rs", [
        "// For",
        "// now, keep both.",
    ])
    flagged("split literal hash", "scripts/tool.py", [
        "# For",
        "# now, keep both.",
    ])
    flagged("split literal hash word", "config.yaml", [
        "# For",
        "# now, keep both.",
    ])
    flagged("split literal doc", "src/lib.rs", [
        "/// For",
        "/// now, keep both.",
    ])
    flagged("split literal inner doc", "src/lib.rs", [
        "//! For",
        "//! now, keep both.",
    ])
    flagged("split literal block", "src/lib.rs", [
        "/* For */",
        "/* now, keep both. */",
    ])
    flagged("split literal block star", "src/lib.rs", [
        "/* For",
        " * now, keep both.",
        " */",
    ])
    flagged("split literal block bare", "src/lib.rs", [
        "/* For",
        "   now, keep both.",
        " */",
    ])
    flagged("split literal css", "assets/site.css", [
        "/* For */",
        "/* now, keep both. */",
    ])
    flagged("split literal css bare", "assets/site.css", [
        "/* For",
        "   now, keep both.",
        " */",
    ])
    flagged("split literal html", "templates/page.html", [
        "<!-- For -->",
        "<!-- now, keep both. -->",
    ])
    flagged("split literal html bare", "templates/page.html", [
        "<!-- For",
        "   now, keep both.",
        " -->",
    ])
    flagged("split literal same line block", "src/lib.rs",
            ["/* For */ /* now, keep both. */"])
    flagged("split literal same line html", "templates/page.html",
            ["<!-- For --> <!-- now, keep both. -->"])
    flagged("split literal trailing", "src/lib.rs", [
        "let a = 1; // For",
        "let b = 2; // now, keep both.",
    ])
    flagged("split literal blank comment", "src/lib.rs", [
        "// For",
        "//",
        "// now, keep both.",
    ])
    flagged("split removal four lines", "src/lib.rs", [
        "// It will",
        "// be",
        "// removed",
        "// once the fix lands.",
    ])
    flagged("split until five lines", "src/lib.rs", [
        "// Hold until",
        "// the new",
        "// crate",
        "// is",
        "// published.",
    ])
    flagged("internal delimiter slash", "src/lib.rs",
            ["// For // now, keep both."])
    flagged("internal delimiter hash", "scripts/tool.py",
            ["# For # now, keep both."])
    flagged("internal delimiter block", "src/lib.rs",
            ["/* For /* now, keep both. */"])
    flagged("split literal bullet", "src/lib.rs", [
        "// * For",
        "// * now, keep both.",
    ])
    flagged("block bare narration", "src/lib.rs", [
        "/*",
        "   Interim pin.",
        " */",
    ])
    flagged("html bare narration", "templates/page.html", [
        "<!--",
        "   Interim pin.",
        " -->",
    ])
    # A split finding quotes the original comment text.
    result = run_stdin(diff("src/lib.rs",
                            ["// For", "// now, keep both."]))
    expect("split finding text", result, 1)
    assert ("src/lib.rs:1: for now: // For // now, keep both."
            in result.stdout), result.stdout
    result = run_stdin(diff("scripts/tool.py",
                            ["# For", "# now, keep both."]))
    expect("split hash finding text", result, 1)
    assert ("scripts/tool.py:1: for now: # For # now, keep both."
            in result.stdout), result.stdout
    # A finding names the file and line.
    result = run_stdin(diff("src/lib.rs", ["fn f() {}", "// For now."]))
    expect("finding location", result, 1)
    assert "src/lib.rs:2:" in result.stdout, result.stdout


    # Bare and variant shapes of the claimed patterns fail.
    flagged("drop once merged", "src/lib.rs",
            ["// Drop the pin once merged."])
    flagged("when published", "src/lib.rs",
            ["// Remove it when published."])
    flagged("once it lands", "src/lib.rs",
            ["// Drop it once it lands."])
    flagged("until it lands", "src/lib.rs",
            ["// Keep both until it lands."])
    flagged("until update lands", "src/lib.rs",
            ["// Keep both until the update lands."])
    flagged("until change lands", "src/lib.rs",
            ["// Keep both until the change lands."])
    flagged("until patch lands", "src/lib.rs",
            ["// Keep both until the patch lands."])
    flagged("green when merged", "src/lib.rs",
            ["// The gate is green when merged."])
    flagged("short term fix", "src/lib.rs",
            ["// A short term fix for the parser."])
    flagged("temporarily pin", "src/lib.rs",
            ["// Temporarily pin the crate."])
    flagged("work-around", "src/lib.rs",
            ["// A work-around for the parser."])
    flagged("stop-gap", "src/lib.rs", ["// A stop-gap unit."])
    flagged("stop gap", "src/lib.rs", ["// A stop gap unit."])
    flagged("this pull request", "scripts/tool.sh",
            ["# This pull request wires the flag."])
    flagged("pull request reference", "src/lib.rs",
            ["// Added in pull request #846."])
    flagged("pr number", "src/lib.rs", ["// Added in PR 846."])
    flagged("until ships", "src/lib.rs",
            ["// Keep both until 0.4.1 ships."])
    flagged("once ships", "src/lib.rs",
            ["// Drop it once 0.4.1 ships."])
    flagged("remove after merge", "src/lib.rs",
            ["// Remove after the merge."])
    flagged("drop named once upstream merges", "src/lib.rs",
            ["// Drop the pin once upstream merges."])
    flagged("delete named when fix lands", "src/lib.rs",
            ["// Delete the pin when the fix lands."])
    flagged("kept red", "src/lib.rs",
            ["// Kept red until the fix lands."])
    flagged("remain red", "src/lib.rs",
            ["// This will remain red."])
    flagged("for-now", "src/lib.rs", ["// Keep both for-now."])
    flagged("until long span", "src/lib.rs",
            ["// Hold until the new crate (from the git tree); "
             "is published."])
    flagged("until upstream merges", "src/lib.rs",
            ["// Pinned until upstream merges."])
    # Split phrases: hyphen wraps, blank lines, and bullet
    # markers do not break the phrase.
    flagged("split hyphen phrase", "src/lib.rs",
            ["// Keep it for-", "// now."])
    flagged("split hyphen word", "src/lib.rs",
            ["// An inter-", "// im pin."])
    flagged("split blank line", "src/lib.rs",
            ["// For", "", "// now, keep both."])
    flagged("split plus bullet", "src/lib.rs",
            ["// + For", "// + now"])
    flagged("split angle bullet", "src/lib.rs",
            ["// > For", "// > now"])
    # Comment forms of the supported kinds are scanned.
    flagged("rust nested block", "src/lib.rs",
            ["/* outer /* inner */ interim pin */"])
    flagged("scss line comment", "assets/site.scss",
            ["// Interim colours."])
    flagged("systemd semicolon", "contrib/freshcrab.service",
            ["; Interim unit."])
    flagged("timer semicolon", "contrib/freshcrab.timer",
            ["; Interim unit."])
    flagged("dockerfile suffix", "dev.Dockerfile",
            ["# Interim image."])
    flagged("lowercase makefile", "makefile", ["# Interim."])
    flagged("mk file", "rules.mk", ["# Interim."])
    flagged("jsonc", "config.jsonc", ["// Interim."])
    flagged("extensionless shebang", "scripts/tool",
            ["#!/bin/sh", "# Interim."])
    # A context line seeds the join and the block state; only
    # the finding touching the added line is reported.
    expect("context-first split", run_stdin(diff_lines(
        "src/lib.rs",
        [(" ", "// For"), ("+", "// now, keep both.")])), 1)
    expect("context block middle", run_stdin(diff_lines(
        "src/lib.rs",
        [(" ", "/*"), ("+", "   Interim pin."), (" ", " */")])), 1)
    expect("context html middle", run_stdin(diff_lines(
        "templates/page.html",
        [(" ", "<!--"), ("+", "   Interim pin."),
         (" ", " -->")])), 1)
    expect("context css middle", run_stdin(diff_lines(
        "assets/site.css",
        [(" ", "/*"), ("+", "   Interim colours."),
         (" ", " */")])), 1)
    expect("context-only narration", run_stdin(diff_lines(
        "src/lib.rs",
        [(" ", "// Interim pin."), ("+", "// The pin.")])), 0)

    # Strings are not comments.
    clean("rust string", "src/lib.rs",
          ['let label = "// for now";'])
    clean("rust hash string", "src/lib.rs",
          ['let label = "# interim";'])
    clean("python string", "scripts/tool.py",
          ['label = "# for now"  # The label text.'])
    clean("shell string", "scripts/tool.sh",
          ['echo "# for now"'])
    clean("url string", "src/lib.rs", [
        'let url = "https://example.invalid/for-now"; '
        "// Fetches the index.",
    ])
    clean("char literal", "src/lib.rs",
          ["let quote = '\"'; // The quote character."])
    clean("attribute", "src/lib.rs", ["#[derive(Debug)]"])
    clean("shell length", "scripts/tool.sh",
          ['count="${#items[@]}" # The item count.'])
    clean("python floor division", "scripts/tool.py",
          ["half = total // 2  # Half the total."])


    # String and literal forms of the declared kinds pass:
    # the marker inside the literal is data.
    clean("rust raw string", "src/lib.rs",
          [r'let s = r#"a " // for now "#;'])
    clean("rust c raw string", "src/lib.rs",
          [r'let s = cr#"a " // for now "#;'])
    clean("rust multiline string", "src/lib.rs",
          ['let s = "a', '// for now";'])
    clean("rust raw multiline", "src/lib.rs",
          ['let s = r#"a', '// for now', '"#;'])
    clean("python triple inner quote", "scripts/tool.py",
          ['s = """a " # for now """'])
    clean("python escaped quote", "scripts/tool.py",
          [r"s = 'a\' # for now'"])
    clean("python continuation string", "scripts/tool.py",
          ["s = 'a\\", "# for now'"])
    clean("shell dollar quote", "scripts/tool.sh",
          [r"s=$'a\' # for now'"])
    clean("shell heredoc", "scripts/tool.sh",
          ["cat <<EOF", "# for now", "EOF"])
    # A here-string queues no heredoc: the comments after it
    # are comments, in each shell kind.
    for path in ("scripts/tool.sh", "scripts/tool.bash",
                 "scripts/tool.zsh", "scripts/tool.fish"):
        flagged("here-string " + path, path, [
            'read -r value <<< "hello"',
            "# for now",
            'echo "$value"',
            "# temporary fix",
        ])
    flagged("here-string quoted word", "scripts/tool.sh",
            ['cat <<<"# for now"', "# temporary fix"])
    flagged("here-string trailing comment", "scripts/tool.sh",
            ["read x <<< hello # for now", "# temporary fix"])
    # A here-string beside a real heredoc queues only the
    # heredoc body, in either order.
    result = run_stdin(diff("scripts/tool.sh", [
        "cat <<<hello; cat <<EOF", "# for now", "EOF",
        "# temporary fix"]))
    expect("here-string then heredoc", result, 1)
    assert "scripts/tool.sh:4:" in result.stdout, result.stdout
    assert "scripts/tool.sh:2:" not in result.stdout, result.stdout
    result = run_stdin(diff("scripts/tool.sh", [
        "cat <<EOF; cat <<<hello", "# for now", "EOF",
        "# temporary fix"]))
    expect("heredoc then here-string", result, 1)
    assert "scripts/tool.sh:4:" in result.stdout, result.stdout
    assert "scripts/tool.sh:2:" not in result.stdout, result.stdout
    # Shift operators queue no heredoc, and a heredoc after
    # an arithmetic expansion still queues its body.
    flagged("arithmetic shift", "scripts/tool.sh",
            ["echo $((a << b))", "# for now"])
    flagged("arithmetic command shift", "scripts/tool.sh",
            ["((x = a << b))", "# for now"])
    flagged("old arithmetic shift", "scripts/tool.sh",
            ["x=$[a<<b]", "# for now"])
    result = run_stdin(diff("scripts/tool.sh", [
        "echo $((1 << 2)); cat <<EOF", "# for now", "EOF",
        "# temporary fix"]))
    expect("arithmetic then heredoc", result, 1)
    assert "scripts/tool.sh:4:" in result.stdout, result.stdout
    assert "scripts/tool.sh:2:" not in result.stdout, result.stdout
    result = run_stdin(diff("scripts/tool.sh", [
        'echo "(("; cat <<EOF', "# for now", "EOF",
        "# temporary fix"]))
    expect("quoted parens then heredoc", result, 1)
    assert "scripts/tool.sh:4:" in result.stdout, result.stdout
    assert "scripts/tool.sh:2:" not in result.stdout, result.stdout
    # A << inside ${ } is parameter-expansion text, not a
    # heredoc opener: the following comment is a comment.
    # Nested expansions, a multiline expansion, and the
    # host syntaxes that embed shell read the same way.
    for opener in ("echo ${x:-<<EOF}", "echo ${x:-<<-EOF}",
                   "echo ${x#<<}", "echo ${x/<< /y}",
                   "echo ${y:-${x:-<<EOF}}",
                   "echo ${x:-$((1<<2))}"):
        flagged("parameter expansion " + opener,
                "scripts/tool.sh", [opener, "# for now"])
    flagged("parameter expansion multiline", "scripts/tool.sh",
            ["echo ${x:-", "<<EOF}", "# for now"])
    flagged("parameter expansion docker", "Dockerfile",
            ["RUN echo ${x:-<<EOF}", "# for now"])
    flagged("parameter expansion spec", "foo.spec",
            ["%prep", "echo ${x:-<<EOF}", "# for now"])
    flagged("parameter expansion make", "Makefile",
            [".ONESHELL:", "all:", "\techo ${x:-<<EOF}",
             "\t# for now"])
    flagged("parameter expansion docker multiline",
            "Dockerfile",
            ["RUN echo ${x:-", "<<EOF}", "# for now"])
    flagged("parameter expansion spec multiline", "foo.spec",
            ["%prep", "echo ${x:-", "<<EOF}", "# for now"])
    # A quoted brace does not close the expansion, and a
    # heredoc after it still queues its body. A command
    # substitution inside the expansion is shell again: its
    # heredoc body is literal.
    result = run_stdin(diff("scripts/tool.sh", [
        "echo ${x:-'}'}; cat <<EOF", "# for now", "EOF",
        "# temporary fix"]))
    expect("parameter quoted brace then heredoc", result, 1)
    assert "scripts/tool.sh:4:" in result.stdout, result.stdout
    assert "scripts/tool.sh:2:" not in result.stdout, \
        result.stdout
    result = run_stdin(diff("scripts/tool.sh", [
        "echo ${x:-$(cat <<EOF", "# for now", "EOF", ")}",
        "# temporary fix"]))
    expect("parameter command substitution heredoc", result, 1)
    assert "scripts/tool.sh:5:" in result.stdout, result.stdout
    assert "scripts/tool.sh:2:" not in result.stdout, \
        result.stdout
    result = run_stdin(diff("scripts/tool.sh", [
        "echo ${x:-`cat <<EOF", "# for now", "EOF", "`}",
        "# temporary fix"]))
    expect("parameter backtick heredoc", result, 1)
    assert "scripts/tool.sh:5:" in result.stdout, result.stdout
    assert "scripts/tool.sh:2:" not in result.stdout, \
        result.stdout
    # A backslash continuation joins the logical line: a
    # comment or a second opener on the joined line is
    # shell, and the body starts after the logical line
    # ends. A blank line ends the logical line, so the
    # comment after it is body text.
    for opener in ("cat <<EOF \\", "cat <<EOF --flag \\",
                   "cat <<EOF && \\"):
        result = run_stdin(diff("scripts/tool.sh", [
            opener, "# for now", "# interim", "EOF",
            "# temporary fix"]))
        expect("continuation comment " + opener, result, 1)
        assert "scripts/tool.sh:2:" in result.stdout, \
            result.stdout
        assert "scripts/tool.sh:3:" not in result.stdout, \
            result.stdout
        assert "scripts/tool.sh:5:" in result.stdout, \
            result.stdout
    result = run_stdin(diff("scripts/tool.sh", [
        "cat <<EOF \\", "\\", "# for now", "# interim",
        "EOF", "# temporary fix"]))
    expect("continuation blank joined line", result, 1)
    assert "scripts/tool.sh:3:" in result.stdout, result.stdout
    assert "scripts/tool.sh:4:" not in result.stdout, \
        result.stdout
    result = run_stdin(diff("scripts/tool.sh", [
        "cat <<EOF \\", "", "# for now", "EOF",
        "# temporary fix"]))
    expect("continuation blank line body", result, 1)
    assert "scripts/tool.sh:3:" not in result.stdout, \
        result.stdout
    assert "scripts/tool.sh:5:" in result.stdout, result.stdout
    result = run_stdin(diff("scripts/tool.sh", [
        "cat <<A \\", "<<B", "body a", "A", "# for now", "B",
        "# temporary fix"]))
    expect("continuation second opener", result, 1)
    assert "scripts/tool.sh:5:" not in result.stdout, \
        result.stdout
    assert "scripts/tool.sh:7:" in result.stdout, result.stdout
    # An opener or delimiter split by the continuation
    # joins before it is read; a split that joins into a
    # here-string queues nothing.
    for opener, joined in (("cat <<\\", "EOF"),
                           ("cat <\\", "<EOF"),
                           ("cat <<EO\\", "F"),
                           ("cat <<-\\", "EOF"),
                           ("cat << \\", "EOF"),
                           ("cat <<'EO'\\", "F")):
        result = run_stdin(diff("scripts/tool.sh", [
            opener, joined, "# for now", "EOF",
            "# temporary fix"]))
        expect("split opener " + opener, result, 1)
        assert "scripts/tool.sh:3:" not in result.stdout, \
            result.stdout
        assert "scripts/tool.sh:5:" in result.stdout, \
            result.stdout
    for opener, joined in (("cat <\\", "<<hello"),
                           ("cat <<\\", "<hello")):
        flagged("split here-string " + opener,
                "scripts/tool.sh",
                [opener, joined, "# for now"])
    # An expansion or operator split by the continuation
    # joins the same way.
    flagged("split parameter expansion", "scripts/tool.sh",
            ["echo $\\", "{x:-<<EOF}", "# for now"])
    flagged("split conditional", "scripts/tool.sh",
            ["if [\\", "[ a == b ]]; then echo ok; fi",
             "# for now"])
    flagged("split arithmetic", "scripts/tool.sh",
            ["echo (\\", "(1<<2))", "# for now"])
    # The host syntaxes carry the joined logical line too:
    # a comment on the joined line is a comment, and the
    # body after it is literal.
    result = run_stdin(diff("Dockerfile", [
        "RUN cat <<EOF \\", "# for now", "# interim", "EOF",
        "# temporary fix"]))
    expect("docker continuation comment", result, 1)
    assert "Dockerfile:2:" in result.stdout, result.stdout
    assert "Dockerfile:3:" not in result.stdout, result.stdout
    assert "Dockerfile:5:" in result.stdout, result.stdout
    result = run_stdin(diff("foo.spec", [
        "%prep", "cat <<EOF \\", "# for now", "# interim",
        "EOF", "# temporary fix"]))
    expect("spec continuation comment", result, 1)
    assert "foo.spec:3:" in result.stdout, result.stdout
    assert "foo.spec:4:" not in result.stdout, result.stdout
    assert "foo.spec:6:" in result.stdout, result.stdout
    result = run_stdin(diff("Dockerfile", [
        "RUN cat <<\\", "EOF", "# for now", "EOF",
        "# temporary fix"]))
    expect("docker split opener", result, 1)
    assert "Dockerfile:3:" not in result.stdout, result.stdout
    assert "Dockerfile:5:" in result.stdout, result.stdout
    result = run_stdin(diff("foo.spec", [
        "%prep", "cat <<\\", "EOF", "# for now", "EOF",
        "# temporary fix"]))
    expect("spec split opener", result, 1)
    assert "foo.spec:4:" not in result.stdout, result.stdout
    assert "foo.spec:6:" in result.stdout, result.stdout
    # Delimiter words name their terminators: punctuation,
    # digits, quoted spaces, and concatenated quotes.
    for opener, terminator in (
            ("cat <<EOF#x", "EOF#x"), ("cat <<EOF:x", "EOF:x"),
            ("cat <<123", "123"), ("cat <<'E OF'", "E OF"),
            ("cat <<'E'OF", "EOF")):
        result = run_stdin(diff("scripts/tool.sh", [
            opener, "# for now", terminator,
            "# temporary fix"]))
        expect("heredoc delimiter " + opener, result, 1)
        assert "scripts/tool.sh:4:" in result.stdout, result.stdout
        assert "scripts/tool.sh:2:" not in result.stdout, \
            result.stdout
    # A plain terminator is exact: an indented delimiter
    # line is body text, and the queue ends at column zero.
    result = run_stdin(diff("scripts/tool.sh", [
        "cat <<EOF", "  EOF", "# for now", "EOF",
        "# temporary fix"]))
    expect("heredoc exact terminator", result, 1)
    assert "scripts/tool.sh:5:" in result.stdout, result.stdout
    assert "scripts/tool.sh:3:" not in result.stdout, result.stdout
    # A multiline string after the opener keeps the queue.
    result = run_stdin(diff("scripts/tool.sh", [
        'cat <<EOF; echo "abc', 'def"', "# for now", "EOF",
        "# temporary fix"]))
    expect("heredoc then multiline string", result, 1)
    assert "scripts/tool.sh:5:" in result.stdout, result.stdout
    assert "scripts/tool.sh:3:" not in result.stdout, result.stdout
    # Ruby heredoc bodies are literal in a value position;
    # append and shift forms queue nothing.
    for opener, body, terminator in (
            ("x = <<~EOS", "  # for now", "  EOS"),
            ("x = <<EOS", "# for now", "EOS"),
            ("x = <<-EOS", "  # for now", "  EOS"),
            ("puts <<EOS", "# for now", "EOS")):
        result = run_stdin(diff("scripts/tool.rb", [
            opener, body, terminator, "# temporary fix"]))
        expect("ruby heredoc " + opener, result, 1)
        assert "scripts/tool.rb:4:" in result.stdout, result.stdout
        assert "scripts/tool.rb:2:" not in result.stdout, \
            result.stdout
    result = run_stdin(diff("scripts/tool.rb", [
        "foo(<<A, <<B)", "# for now", "A", "# temporary fix",
        "B", "# interim"]))
    expect("ruby two heredocs", result, 1)
    assert "scripts/tool.rb:6:" in result.stdout, result.stdout
    assert "scripts/tool.rb:2:" not in result.stdout, result.stdout
    assert "scripts/tool.rb:4:" not in result.stdout, result.stdout
    flagged("ruby append", "scripts/tool.rb",
            ["arr << item", "# for now"])
    flagged("ruby append string", "scripts/tool.rb",
            ['arr<<"EOS"', "# for now"])
    flagged("ruby shift", "scripts/tool.rb",
            ["x = a << b", "# for now"])
    # Dockerfile RUN/COPY heredoc bodies are literal; the
    # exec form and a here-string queue nothing.
    for opener in ("RUN <<EOF", "RUN cat <<EOF",
                   "COPY <<EOF /app/file"):
        result = run_stdin(diff("Dockerfile", [
            opener, "# for now", "EOF", "# temporary fix"]))
        expect("docker heredoc " + opener, result, 1)
        assert "Dockerfile:4:" in result.stdout, result.stdout
        assert "Dockerfile:2:" not in result.stdout, result.stdout
    flagged("docker exec form", "Dockerfile",
            ['RUN ["echo", "<<EOF"]', "# for now"])
    flagged("docker here-string", "Dockerfile",
            ["RUN cat <<<hello", "# for now"])
    flagged("docker arithmetic shift", "Dockerfile",
            ["RUN echo $((a << b))", "# for now"])
    # Spec shell sections queue heredocs; text sections and
    # a here-string queue nothing.
    result = run_stdin(diff("foo.spec", [
        "%prep", "cat <<EOF", "# for now", "EOF",
        "# temporary fix"]))
    expect("spec heredoc", result, 1)
    assert "foo.spec:5:" in result.stdout, result.stdout
    assert "foo.spec:3:" not in result.stdout, result.stdout
    flagged("spec text section", "foo.spec",
            ["%description", "cat <<EOF", "# for now"])
    flagged("spec here-string", "foo.spec",
            ["%prep", "cat <<<hello", "# for now"])
    # Make recipe heredocs are literal under .ONESHELL and
    # in a backslash-joined recipe; a plain recipe and a
    # variable assignment queue nothing. A define body is
    # literal text.
    result = run_stdin(diff("Makefile", [
        ".ONESHELL:", "all:", "\tcat <<EOF", "\t# for now",
        "\tEOF", "# temporary fix"]))
    expect("make oneshell heredoc", result, 1)
    assert "Makefile:6:" in result.stdout, result.stdout
    assert "Makefile:4:" not in result.stdout, result.stdout
    result = run_stdin(diff("Makefile", [
        "all:", "\tcat <<EOF; \\", "\t# for now \\",
        "\tEOF", "# temporary fix"]))
    expect("make continuation heredoc", result, 1)
    assert "Makefile:5:" in result.stdout, result.stdout
    assert "Makefile:3:" not in result.stdout, result.stdout
    flagged("make plain recipe heredoc", "Makefile",
            ["all:", "\tcat <<EOF", "\t# for now"])
    flagged("make assignment", "Makefile",
            ["VALUE = <<EOF", "# for now"])
    result = run_stdin(diff("Makefile", [
        "define TEXT", "# for now", "endef",
        "# temporary fix"]))
    expect("make define body", result, 1)
    assert "Makefile:4:" in result.stdout, result.stdout
    assert "Makefile:2:" not in result.stdout, result.stdout
    clean("yaml block scalar", "config.yaml",
          ["key: |", "  # for now", "other: 1"])
    clean("toml literal multiline", "Cargo.toml",
          ["s = " + chr(39)*3, "# for now", chr(39)*3])
    clean("toml basic multiline", "Cargo.toml",
          ["s = " + chr(34)*3, "# for now", chr(34)*3])
    clean("css single-quoted string", "assets/site.css",
          ["a { content: '/* for now */'; }"])
    clean("html attribute", "templates/page.html",
          ['<a title="<!-- for now -->">x</a>'])
    clean("awk regex", "tool.awk", [r"/a # for now/ { print }"])
    clean("js single-quoted string", "app.js",
          ["let s = '// for now';"])
    clean("js template literal", "app.js",
          ["let s = `// for now`;"])
    clean("go raw string", "main.go", ["s := `// for now`"])
    clean("java text block", "Main.java",
          ["String s = " + chr(34)*3, '" // for now', chr(34)*3 + ";"])
    # Inline markers that are arguments or literal patterns in
    # full-line comment kinds pass.
    clean("dockerfile inline hash", "Dockerfile",
          ["RUN echo hi # for now"])
    clean("systemd inline hash", "contrib/freshcrab.service",
          ["ExecStart=/bin/echo # for now"])
    clean("gitignore escaped hash", ".gitignore",
          [r"\# for now"])
    # Runtime senses of released and merged pass.
    clean("until it released", "src/lib.rs",
          ["// Blocks until it is released."])
    clean("until connection released", "src/lib.rs",
          ["// Blocks until the connection is released."])
    clean("once it released", "src/lib.rs",
          ["// Wakes once it is released."])
    clean("until merged into index", "src/lib.rs",
          ["// Retries until merged into the index."])
    clean("until order ships", "src/lib.rs",
          ["// Waits until the order ships."])
    clean("until message published", "src/lib.rs",
          ["// Waits until the message is published."])

    # Domain vocabulary that shares words with the patterns
    # passes: the comment states a current fact.
    clean("temporary directory", "src/lib.rs",
          ["// The temporary directory is removed on drop."])
    clean("lock released", "src/lib.rs",
          ["// Blocks until the lock is released."])
    clean("once lock released", "src/lib.rs",
          ["// Runs once the lock is released."])
    clean("runtime lands", "src/lib.rs",
          ["// Completes once the verdict sidecar lands."])
    clean("follow-up record", "src/lib.rs",
          ["/// The follow-up path is still a record."])
    clean("placeholder tag", "scripts/tool.sh",
          ["# The placeholder tag carries no version."])
    clean("identifier", "src/lib.rs",
          ["// The interim_dir is swept on startup."])
    clean("once released waiters", "src/lib.rs",
          ["// Once released, the waiters wake."])
    clean("plus content", "src/lib.rs",
          ["++counter;", "// The counter."])
    clean("later pr run", "src/lib.rs",
          ["// A later PR run reports beside it."])
    clean("request lands", "src/lib.rs",
          ["// Serves stale state until a request lands."])
    clean("remove on runtime condition", "src/lib.rs",
          ["// Remove it when the spawn never landed."])
    clean("once merged runtime", "src/lib.rs",
          ["// The head blocks verification once merged."])
    clean("lock when taken", "src/lib.rs",
          ["/// The lock (when one was taken) is released."])
    clean("reservation released", "src/lib.rs",
          ["// Once the reservation is released the slot frees."])
    clean("on purpose", "src/lib.rs",
          ["// Unfiltered on purpose: the canary reads all rows."])
    # Domain vocabulary split over lines passes.
    clean("split temporary directory", "src/lib.rs", [
        "// The temporary",
        "// directory is removed on drop.",
    ])
    clean("split lock released", "src/lib.rs", [
        "// Blocks until the lock",
        "// is released.",
    ])
    clean("split same line block", "src/lib.rs",
          ["/* The temporary */ /* directory is removed. */"])
    # A code line between comments breaks the run.
    clean("split across code", "src/lib.rs", [
        "// For",
        "fn f() {}",
        "// now, keep both.",
    ])

    # Only added lines count; removed and context lines pass.
    clean("removed narration", "src/lib.rs", ["// The pin."],
          removed=["// Interim pin for now."])
    clean("context narration", "src/lib.rs", ["// The pin."],
          context=["// Interim pin for now."])
    # Prose and generated assets are out of scope.
    clean("markdown", "docs/notes.md", ["Interim notes for now."])
    clean("man page", "man/freshcrab.1", [".\\\" Interim for now."])
    clean("completions", "completions/freshcrab.zsh",
          ["# Interim for now."])

    # Git mode diffs two revisions.
    with tempfile.TemporaryDirectory() as tmp:
        def git(*args):
            subprocess.run(["git", "-C", tmp, *args], check=True,
                           capture_output=True, text=True)

        git("init", "-q")
        git("config", "user.email", "test@example.invalid")
        git("config", "user.name", "test")
        with open(os.path.join(tmp, "lib.rs"), "w",
                  encoding="utf-8") as handle:
            handle.write("// The pin.\n")
        git("add", "lib.rs")
        git("commit", "-qm", "base")
        with open(os.path.join(tmp, "lib.rs"), "a",
                  encoding="utf-8") as handle:
            handle.write("// Interim pin for now.\n")
        git("commit", "-qam", "narration")
        result = subprocess.run(
            [sys.executable, SCRIPT, "HEAD~1", "HEAD"], cwd=tmp,
            capture_output=True, text=True, check=False)
        expect("git mode flags", result, 1)
        assert "lib.rs:2:" in result.stdout, result.stdout
        result = subprocess.run(
            [sys.executable, SCRIPT, "HEAD", "HEAD"], cwd=tmp,
            capture_output=True, text=True, check=False)
        expect("git mode clean", result, 0)
        result = subprocess.run(
            [sys.executable, SCRIPT, "no-such-ref", "HEAD"], cwd=tmp,
            capture_output=True, text=True, check=False)
        expect("git mode bad ref", result, 2)
        # Tree mode checks every tracked comment: the narration
        # line committed above fails, a clean tree passes.
        result = subprocess.run(
            [sys.executable, SCRIPT, "--tree"], cwd=tmp,
            capture_output=True, text=True, check=False)
        expect("tree mode flags", result, 1)
        assert "lib.rs:2:" in result.stdout, result.stdout
        with open(os.path.join(tmp, "lib.rs"), "w",
                  encoding="utf-8") as handle:
            handle.write("// The pin.\n")
        git("commit", "-qam", "clean")
        result = subprocess.run(
            [sys.executable, SCRIPT, "--tree"], cwd=tmp,
            capture_output=True, text=True, check=False)
        expect("tree mode clean", result, 0)

    # Tree mode joins split phrases and reads bare block
    # continuation lines.
    with tempfile.TemporaryDirectory() as tmp:
        def git(*args):
            subprocess.run(["git", "-C", tmp, *args], check=True,
                           capture_output=True, text=True)

        git("init", "-q")
        git("config", "user.email", "test@example.invalid")
        git("config", "user.name", "test")
        with open(os.path.join(tmp, "lib.rs"), "w",
                  encoding="utf-8") as handle:
            handle.write("/* For\n   now, keep both.\n */\n")
        git("add", "lib.rs")
        git("commit", "-qm", "split")
        result = subprocess.run(
            [sys.executable, SCRIPT, "--tree"], cwd=tmp,
            capture_output=True, text=True, check=False)
        expect("tree mode split flags", result, 1)
        assert "lib.rs:1:" in result.stdout, result.stdout


    # A quote mid-plain-scalar in YAML is scalar text, not a
    # string opener; the comment after it still counts, and
    # the next comment line is not swallowed.
    flagged("yaml apostrophe", "config.yaml",
            ["key: don't # for now"])
    flagged("yaml apostrophe cascade", "config.yaml",
            ["key: it's fine", "# interim pin", "other: 1"])
    flagged("yaml plain double quote", "config.yaml",
            ['key: say "hi # for now'])
    clean("yaml quoted hash", "config.yaml",
          ["key: 'a # for now' # The key."])
    clean("yaml anchor quoted hash", "config.yaml",
          ["key: &a 'x # for now' # The key."])
    clean("yaml flow quoted hash", "config.yaml",
          ["key: ['a # for now'] # The key."])
    # Decorated and numbered split phrases join; an en/em
    # dash wrap joins like a hyphen wrap.
    flagged("split decoration underscore", "src/lib.rs",
            ["//_ For", "//_ now"])
    flagged("split decoration equals", "src/lib.rs",
            ["//= For", "//= now"])
    flagged("split decoration tilde", "src/lib.rs",
            ["//~ For", "//~ now"])
    flagged("split decoration trailing", "src/lib.rs",
            ["// For ==", "// now"])
    flagged("split numbered", "src/lib.rs",
            ["// 1. For", "// 2. now"])
    flagged("split numbered paren", "src/lib.rs",
            ["// (1) For", "// (2) now"])
    flagged("split emphasis", "src/lib.rs",
            ["// **For**", "// **now**"])
    flagged("split en dash wrap", "src/lib.rs",
            ["// Keep for\u2013", "// now"])
    flagged("split em dash wrap", "src/lib.rs",
            ["// Keep for\u2014", "// now"])
    # JS regex positions and template interpolation comments.
    flagged("js instanceof regex", "app.js",
            ["let x = a instanceof /}/; // for now"])
    flagged("js throw regex", "app.js",
            ["throw /}/; // for now"])
    flagged("js control paren regex", "app.js",
            ["if (x) /}/.test(y); // for now"])
    flagged("js while paren regex", "app.js",
            ["while (x) /}/.test(y); // for now"])
    flagged("js postfix division", "app.js",
            ["let y = x++ / 2; // for now"])
    flagged("js postfix minus division", "app.js",
            ["let y = x-- / 2; // for now"])
    flagged("js call division", "app.js",
            ["let y = f(x) / 2; // for now"])
    flagged("js template interpolation comment", "app.js",
            ["let s = `a ${x /* for now */} b`;"])
    flagged("js template nested interpolation", "app.js",
            ["let s = `a ${`b ${x /* interim */} c`} d`;"])
    flagged("js template line comment", "app.js",
            ["let s = `a ${x // for now", "} b`;"])
    clean("js template nested text", "app.js",
          ["let s = `a ${`b // for now`} d`;"])
    clean("js template interpolation string", "app.js",
          ["let s = `a ${'// for now'} b`;"])
    clean("js template interpolation regex", "app.js",
          ["let s = `a ${/}/.test(x)} b`; // The test."])
    # Shell heredoc: <<- strips tabs only, and a closed (( ))
    # earlier on the line does not disable the heredoc.
    clean("shell heredoc space delimiter", "scripts/tool.sh",
          ["cat <<-EOF", "  EOF", "# for now", "EOF"])
    clean("shell heredoc after arithmetic", "scripts/tool.sh",
          ["((x=1)); cat <<EOF", "# for now", "EOF"])
    clean("shell shift then heredoc", "scripts/tool.sh",
          ["x=$((1<<2)); cat <<EOF", "# for now", "EOF"])
    clean("shell heredoc trailing space", "scripts/tool.sh",
          ["cat <<EOF", "EOF ", "# for now", "EOF"])
    # Make, Ruby, Awk, and HTML lexing.
    flagged("make quote comment", "Makefile",
            ["VAR = don't # interim"])
    flagged("make double backslash hash", "Makefile",
            [r"VAR = a\\# interim"])
    clean("make escaped hash", "Makefile",
          [r"VAR = a\#b # The variable."])
    clean("make recipe string", "Makefile",
          ["all:", "\techo \"# for now\" # The echo."])
    flagged("make recipe comment", "Makefile",
            ["all:", "\techo hi # interim"])
    clean("make define body", "Makefile",
          ["define X", "# for now", "endef"])
    clean("ruby regex", "tool.rb", ["x = /# for now/"])
    clean("ruby puts regex", "tool.rb", ["puts /# for now/"])
    clean("ruby when regex", "tool.rb",
          ["when /# for now/ then x"])
    clean("ruby percent words", "tool.rb",
          ["puts %w[a # b] # The list."])
    flagged("ruby division comment", "tool.rb",
            ["x = a / b # interim"])
    clean("awk print regex", "tool.awk",
          ["{ print /# for now/ }"])
    clean("awk match regex", "tool.awk",
          ["{ match($0, /# for now/) }"])
    flagged("awk division comment", "tool.awk",
          ["{ x = a / b } # interim"])
    result = run_stdin(diff(
        "templates/page.html",
        ["<!-- interim --!>", "<p>for now</p>"]))
    expect("html abrupt closing", result, 1)
    assert "page.html:2:" not in result.stdout, result.stdout
    clean("html abrupt empty", "templates/page.html",
          ["<!-->", "<p>for now</p>"])
    # Bare conditions with process context flag; runtime
    # subjects before the trigger pass.
    flagged("bare once merged", "src/lib.rs",
            ["// Keep both once merged."])
    flagged("bare when published", "src/lib.rs",
            ["// Keep both when published."])
    flagged("bare once released", "src/lib.rs",
            ["// Keep both once released."])
    flagged("once published remove", "src/lib.rs",
            ["// Once published, remove this."])
    clean("blocks until released", "src/lib.rs",
          ["// Blocks until released."])
    clean("blocks once released", "src/lib.rs",
          ["// Blocks once released."])
    clean("drop request lands", "src/lib.rs",
          ["// Drop the request once it lands."])
    clean("drop lock released", "src/lib.rs",
          ["// Drop the lock once it is released."])
    clean("drop message published", "src/lib.rs",
          ["// Drop the message once it is published."])
    clean("drop order ships", "src/lib.rs",
          ["// Drop the order once it ships."])
    clean("once lock released remove", "src/lib.rs",
          ["// Once the lock is released, remove it."])
    # Code between same-line comments breaks the join, and a
    # finding is reported once per line and label.
    clean("same line code between", "src/lib.rs",
          ["/* For */ f(); /* now, keep both. */"])
    result = run_stdin(diff("src/lib.rs",
                            ["// For now, for", "// now."]))
    expect("duplicate finding", result, 1)
    assert result.stdout.count("for now:") == 1, result.stdout

    # Code between two comments breaks the join: code after
    # a block comment, or code before a comment that follows
    # a full-line comment, in each lexer family. Consecutive
    # trailing comments still join as a column, and a trailing
    # comment continues onto a full-line comment.
    clean("code after block comment", "src/lib.rs",
          ["/* until the fix */ code();", "/* lands */"])
    clean("full line then trailing", "src/lib.rs",
          ["// remove this once", "code(); // the fix lands"])
    clean("full line then brace trailing", "src/lib.rs",
          ["// until the fix", "} // lands"])
    clean("python full then trailing", "tool.py",
          ["# until the fix", "x = 1 # lands"])
    clean("yaml full then trailing", "config.yml",
          ["# until the fix", "key: value # lands"])
    clean("html full then tag", "page.html",
          ["<!-- until the fix -->",
           "<p>x</p> <!-- lands -->"])
    clean("shell full then trailing", "tool.sh",
          ["# until the fix", "echo hi # lands"])
    flagged("trailing then full line", "src/lib.rs",
            ["let a = 1; // For", "// now, keep both."])
    flagged("trailing block column", "src/lib.rs",
            ["let a = 1; /* For */", "let b = 2; /* now */"])
    clean("block code between lines", "src/lib.rs",
          ["/* For */ f();", "/* now, keep both. */"])
    # A context-free stdin hunk can start inside a block
    # comment, so a bare continuation line scans there.
    flagged("stdin block continuation", "src/lib.rs",
            ["    * interim;"])
    # A form feed or U+2028 inside a line is not a line
    # break: the comment after it is on the added line.
    flagged("form feed in line", "src/lib.rs",
            ["// clean\f// interim"])
    flagged("line separator in line", "src/lib.rs",
            ["// clean\u2028// interim"])
    # A shell heredoc queue survives a quote opened on the
    # heredoc line, an arithmetic continuation, and a
    # backslash continuation; the body starts after the
    # logical line ends.
    clean("shell heredoc double quote", "tool.sh",
          ['cat <<EOF "foo', 'bar"', "# interim in body",
           "EOF"])
    clean("shell heredoc single quote", "tool.sh",
          ["cat <<EOF 'foo", "bar'", "# interim in body",
           "EOF"])
    clean("shell heredoc dollar quote", "tool.sh",
          ["cat <<EOF $'foo", "bar'", "# interim in body",
           "EOF"])
    flagged("shell heredoc quote comment", "tool.sh",
            ['cat <<EOF "foo', 'bar" # interim', "body",
             "EOF"])
    flagged("shell heredoc arithmetic continuation",
            "tool.sh",
            ["cat <<EOF; ((x=", "1)) # interim", "body",
             "EOF"])
    flagged("shell heredoc backslash continuation",
            "tool.sh",
            ["cat <<EOF \\", "arg # interim", "body", "EOF"])
    # Ruby heredocs: squiggly, dash, plain, and quoted forms
    # queue their bodies; block markers inside a body are
    # body text. The append operator is not a heredoc.
    clean("ruby squiggly heredoc", "tool.rb",
          ["x = <<~EOS", "# interim in body", "EOS"])
    clean("ruby dash heredoc", "tool.rb",
          ["x = <<-EOS", "  # interim in body", "  EOS"])
    clean("ruby plain heredoc", "tool.rb",
          ["x = <<EOS", "# interim in body", "EOS"])
    clean("ruby quoted heredoc", "tool.rb",
          ["x = <<~'EOS'", "# interim in body", "EOS"])
    clean("ruby heredoc pair", "tool.rb",
          ["foo(<<~A, <<~B)", "# interim in a", "A",
           "# interim in b", "B"])
    clean("ruby begin in heredoc body", "tool.rb",
          ["x = <<~EOS", "=begin", "interim body", "EOS",
           "# The value."])
    flagged("ruby heredoc opener comment", "tool.rb",
            ["x = <<~EOS # interim", "body", "EOS"])
    flagged("ruby comment after heredoc", "tool.rb",
            ["x = <<~EOS", "body", "EOS", "# interim"])
    flagged("ruby append comment", "tool.rb",
            ["arr << item # interim"])
    # An unquoted url(...) address is one token in SCSS,
    # Less, and CSS; a comment after it still counts.
    clean("scss protocol relative url", "site.scss",
          ["a{background:url(//cdn.example/interim.png)}"])
    clean("less protocol relative url", "site.less",
          ["a{background:url(//cdn.example/interim.png)}"])
    clean("css url block text", "site.css",
          ["a{background:url(/*interim*/x.png)}"])
    flagged("scss comment after url", "site.scss",
            ["a{background:url(//cdn.example/x.png)}"
             " // interim"])
    # A string directly after a keyword opens a string in
    # Python and Rust, prefix forms included.
    clean("python return string", "tool.py",
          ['return"# interim"'])
    clean("python yield string", "tool.py",
          ["yield'# interim'"])
    clean("python return prefix string", "tool.py",
          ['returnrb"# interim"'])
    clean("rust return string", "src/lib.rs",
          ['return"// interim";'])
    clean("rust match string", "src/lib.rs",
          ['match"// interim" {}'])
    clean("rust return byte string", "src/lib.rs",
          ['returnb"// interim";'])
    clean("rust return raw string", "src/lib.rs",
          ['returnr#"// interim"#;'])
    # A line of many block comments scans in linear time and
    # a narration comment after them still flags once.
    clean("many block comments", "src/lib.rs",
          ["/* a */ " * 5000])
    result = run_stdin(diff(
        "src/lib.rs", ["/* a */ " * 5000 + "/* interim */"]))
    expect("many block comments narration", result, 1)
    assert result.stdout.count("interim:") == 1, result.stdout

    # A shift in a shell subscript, compound-assignment
    # subscript, or ${ } expansion queues no heredoc: the
    # comment after it counts, and a real heredoc after the
    # same context still queues its body. The same shapes
    # after declare or echo are heredocs.
    for opener in ("a[i<<j]=x", "a[i<<j]+=x",
                   "a=([i<<j]=x)",
                   "declare -A a=([i<<j]=x)",
                   "echo ${a[i<<j]}", "echo ${x:-a<<b}",
                   "echo ${x/a<<b/c}"):
        flagged("shell shift context " + opener,
                "scripts/tool.sh", [opener, "# interim"])
        result = run_stdin(diff("scripts/tool.sh", [
            opener + "; cat <<EOF", "# interim", "EOF",
            "# temporary fix"]))
        expect("shell heredoc after " + opener, result, 1)
        assert "scripts/tool.sh:4:" in result.stdout, \
            result.stdout
        assert "scripts/tool.sh:2:" not in result.stdout, \
            result.stdout
    result = run_stdin(diff("scripts/tool.sh", [
        "a[i<<j]=x<<EOF", "# interim", "EOF",
        "# temporary fix"]))
    expect("shell heredoc value after subscript", result, 1)
    assert "scripts/tool.sh:4:" in result.stdout, result.stdout
    assert "scripts/tool.sh:2:" not in result.stdout, \
        result.stdout
    for opener, terminator in (
            ("declare a[i<<j]=x", "j]=x"),
            ("echo a[i<<j]", "j]")):
        result = run_stdin(diff("scripts/tool.sh", [
            opener, "# interim", terminator,
            "# temporary fix"]))
        expect("shell heredoc shape " + opener, result, 1)
        assert "scripts/tool.sh:4:" in result.stdout, \
            result.stdout
        assert "scripts/tool.sh:2:" not in result.stdout, \
            result.stdout
    flagged("shell multiline compound", "scripts/tool.sh",
            ["a=(", "[i<<j]=x", ")", "# interim"])
    flagged("shell multiline expansion", "scripts/tool.sh",
            ["echo ${x:-", "a<<b}", "# interim"])
    flagged("shell expansion hash text", "scripts/tool.sh",
            ["echo ${x:-a # interim}", "# temporary fix"])
    flagged("shell compound comment", "scripts/tool.sh",
            ["a=(x # interim", ")"])
    result = run_stdin(diff("scripts/tool.sh", [
        "echo ${x:-$(cat <<EOF)}", "# interim", "EOF",
        "# temporary fix"]))
    expect("shell heredoc in expansion substitution",
           result, 1)
    assert "scripts/tool.sh:4:" in result.stdout, result.stdout
    assert "scripts/tool.sh:2:" not in result.stdout, \
        result.stdout
    # Anchor and tag properties sit between the YAML marker
    # and the block scalar indicator; the body is scalar
    # content and a comment after the block still counts.
    for header in ("key: &a |", "key: !!str |",
                   "key: !mytag |", "key: &a >-",
                   "- &a |", "key: &a | # The value.",
                   "key: &a !!str |", "key: !!str &a |",
                   "key: !<tag:example.com,2026:foo> |"):
        result = run_stdin(diff("config.yaml", [
            header, "  # interim body",
            "other: 1 # temporary fix"]))
        expect("yaml property block " + header, result, 1)
        assert "config.yaml:3:" in result.stdout, result.stdout
        assert "config.yaml:2:" not in result.stdout, \
            result.stdout
    clean("yaml root anchor block", "config.yaml",
          ["&a |", "  # interim body"])
    flagged("yaml plain anchor value", "config.yaml",
            ["key: &a b |", "# interim"])
    # Literal forms in the declared kinds: Swift raw strings
    # and regex literals, Ruby percent literals with nested
    # paired delimiters and the %s/%x letters, XML CDATA,
    # and HTML RCDATA and raw-text sections. A comment
    # after the literal still counts.
    clean("swift raw string", "app.swift",
          [r'let s = #"a " // interim"#'])
    clean("swift raw string hashes", "app.swift",
          [r'let s = ##"a "# // interim"##'])
    flagged("swift raw multiline comment", "app.swift",
            ['let s = #"""', "// interim", '"""#',
             "// temporary fix"])
    clean("swift regex literal", "app.swift",
          [r"let r = /a\/\/ interim/"])
    clean("swift extended regex", "app.swift",
          ["let r = #/a // interim/#"])
    flagged("swift division comment", "app.swift",
            ["let x = a / b // interim"])
    flagged("swift comment after raw", "app.swift",
            [r'let s = #"a"# // interim'])
    clean("ruby percent words nested", "tool.rb",
          ["x = %w[a[b] # interim]"])
    clean("ruby percent quote nested", "tool.rb",
          ["x = %q{a{b} # interim}"])
    clean("ruby percent regex nested", "tool.rb",
          ["x = %r{a{b} # interim}"])
    clean("ruby percent symbol", "tool.rb",
          ["x = %s{# interim}"])
    clean("ruby percent command nested", "tool.rb",
          ["x = %x{echo {a} # interim}"])
    flagged("ruby percent multiline comment", "tool.rb",
            ["x = %w[a[b]", "# interim", "]",
             "# temporary fix"])
    flagged("ruby comment after percent", "tool.rb",
            ["x = %w[a[b]] # interim"])
    clean("xml cdata", "doc.xml",
          ["<x><![CDATA[a > b <!-- interim -->]]></x>"])
    clean("svg cdata", "img.svg",
          ["<x><![CDATA[a > b <!-- interim -->]]></x>"])
    flagged("xml cdata multiline comment", "doc.xml",
            ["<x><![CDATA[", "<!-- interim -->", "]]></x>",
             "<!-- temporary fix -->"])
    clean("html textarea text", "page.html",
          ["<textarea><!-- interim --></textarea>"])
    clean("html title text", "page.html",
          ["<title><!-- interim --></title>"])
    flagged("html textarea multiline comment", "page.html",
            ["<textarea>", "<!-- interim -->", "</textarea>",
             "<!-- temporary fix -->"])
    clean("html script text", "page.html",
          ["<script><!-- interim --></script>"])
    flagged("xml title comment", "doc.xml",
            ["<title><!-- interim --></title>"])
    flagged("html comment after textarea", "page.html",
            ["<textarea>x</textarea><!-- interim -->"])
    clean("rust raw empty comment", "src/lib.rs",
          [r'let s = r#""#; // The value.'])
    flagged("rust raw empty then comment", "src/lib.rs",
            [r'let s = r#""#; // interim'])
    clean("c raw quote content", "main.c",
          [r'char *s = R"x(" // interim)x";'])
    # Hyphenated naming compounds and URL tokens are names,
    # like the underscore identifier; the bare words and
    # the prose around a URL still count.
    for comment in ("// The interim-cache is cleaned on drop.",
                    "// The interim-state file is swept.",
                    "// The interim-dir is swept.",
                    "// The workaround-mode flag is parsed.",
                    "// The --interim-mode flag is parsed.",
                    "// The stopgap-unit is swept.",
                    "// See https://example.invalid/interim"
                    "/guide."):
        clean("naming compound " + comment, "src/lib.rs",
              [comment])
    clean("split naming compound", "src/lib.rs",
          ["// The interim-", "// cache is swept."])
    flagged("url then narration", "src/lib.rs",
            ["// See https://example.invalid/interim/guide"
             " for now."])
    flagged("bare interim noun", "src/lib.rs",
            ["// The interim cache is swept."])
    flagged("temporary fix hyphen", "src/lib.rs",
            ["// A temporary-fix for the parser."])
    flagged("compound removal condition", "src/lib.rs",
            ["// Remove the interim-cache once merged."])
    # Zero-hash Rust raw strings and Swift raw strings are
    # literal content; a real comment after one still counts.
    clean("rust zero-hash raw", "src/lib.rs",
          [r'let s = r" / // for now / ";'])
    clean("rust zero-hash byte raw", "src/lib.rs",
          [r'let s = br"// for now";'])
    clean("rust zero-hash c raw", "src/lib.rs",
          [r'let s = cr"// for now";'])
    flagged("rust zero-hash raw comment", "src/lib.rs",
            [r'let s = r"// x"; // interim'])
    flagged("rust empty raw comment", "src/lib.rs",
            [r'let s = r#""#; // interim'])
    flagged("c empty raw comment", "src/lib.cpp",
            [r'auto s = R"()"; // interim'])
    clean("swift raw string", "src/App.swift",
          [r'let s = #"a " // for now "#'])
    clean("swift raw string two hashes", "src/App.swift",
          [r'let s = ##"a "# // for now "##'])
    clean("swift raw multiline", "src/App.swift",
          ['let s = #"""', "// for now", '"""#'])
    clean("swift raw interior", "src/App.swift",
          ['let s = #"a', "// for now", '"#'])
    flagged("swift raw comment", "src/App.swift",
            [r'let s = #"a"# // interim'])
    flagged("swift nested block", "src/App.swift",
            ["/* outer /* inner */ interim pin */"])
    # YAML anchor and tag properties before a block scalar
    # header keep the body literal; the header comment and
    # the comment after the body still count.
    for header in ("x: &a |", "x: !!str |", "x: &a !!str |",
                   "x: !!str &a |", "- &a |", "x: &a >",
                   "x: !<tag:example> |", "? &a |"):
        clean("yaml property block " + header, "config.yaml",
              [header, "  # for now", "other: 1"])
    flagged("yaml block header comment", "config.yaml",
            ["x: &a | # interim", "  body", "other: 1"])
    result = run_stdin(diff("config.yaml", [
        "x: &a |", "  body", "# interim"]))
    expect("yaml block then comment", result, 1)
    assert "config.yaml:3:" in result.stdout, result.stdout
    assert "config.yaml:2:" not in result.stdout, result.stdout
    # HTML raw-text and RCDATA bodies are literal content;
    # a comment after the element still counts, and XML
    # reads no raw text.
    for element in ("textarea", "title", "script", "style"):
        clean("html raw " + element, "templates/page.html",
              [f"<{element}><!-- for now --></{element}>"])
    clean("html textarea multiline", "templates/page.html",
          ["<textarea>", "<!-- for now -->", "</textarea>"])
    clean("html raw uppercase", "templates/page.html",
          ["<TEXTAREA><!-- for now --></TEXTAREA>"])
    clean("html raw partial end", "templates/page.html",
          ["<textarea><!-- for now --></textareax></textarea>"])
    flagged("html raw then comment", "templates/page.html",
            ["<textarea>x</textarea><!-- interim -->"])
    flagged("xml title comment", "templates/page.xml",
            ["<title><!-- interim --></title>"])
    # Bare published and pronoun ships runtime senses pass;
    # the process shapes still fail.
    clean("when published subscribers", "src/lib.rs",
          ["// When published, subscribers wake."])
    clean("once merged rows", "src/lib.rs",
          ["// Once merged, the rows combine."])
    flagged("once published keep", "src/lib.rs",
            ["// Once published, keep both."])
    flagged("once released keep", "src/lib.rs",
            ["// Once released, keep both."])
    clean("parcel ships", "src/lib.rs",
          ["// The parcel waits until it ships."])
    clean("drop parcel ships", "src/lib.rs",
          ["// Drop the parcel once it ships."])
    flagged("until it ships", "src/lib.rs",
            ["// Keep both until it ships."])
    flagged("pr hash reference", "src/lib.rs",
            ["// PR#846 wires it."])
    flagged("pull request hash reference", "src/lib.rs",
            ["// Added in pull request#846."])
    flagged("split until single letters", "src/lib.rs",
            ["// Keep until"]
            + [f"// {letter}" for letter in "abcdefghijk"]
            + ["// published"])
    flagged("until fix published", "src/lib.rs",
            ["// Keep both until the fix published."])
    clean("release was published", "src/lib.rs",
          ["// The hook runs when the release was published."])
    flagged("once it merged", "src/lib.rs",
            ["// Drop it once it merged."])
    # A # inside a make reference is literal text, in an
    # assignment and in a recipe; the comment after the
    # reference still counts.
    clean("make shell reference hash", "Makefile",
          ["X := $(shell echo '# for now')"])
    clean("make info reference hash", "Makefile",
          ["$(info # for now)"])
    clean("make brace reference hash", "Makefile",
          ["X := ${shell echo '# for now'}"])
    clean("make nested reference hash", "Makefile",
          ["X := $(if x,$(info # for now),y)"])
    flagged("make reference then comment", "Makefile",
            ["X := $(shell echo hi) # interim"])
    clean("make recipe reference hash", "Makefile",
          ["all:", "\techo $(info # for now)"])
    flagged("make recipe reference comment", "Makefile",
            ["all:", "\techo $(info hi) # interim"])
    clean("make reference continuation", "Makefile",
          ["X := $(shell echo \\",
           "  '# for now')", "Y := 1"])
    # A comment line inside a systemd or ini continuation
    # is a comment, and the continuation persists past it:
    # the value line after it still joins, and the next
    # comment counts too.
    result = run_stdin(diff("contrib/freshcrab.service", [
        "ExecStart=/bin/echo \\", "  # interim", "  arg",
        "# temporary fix"]))
    expect("systemd continuation comment", result, 1)
    assert "freshcrab.service:2:" in result.stdout, result.stdout
    assert "freshcrab.service:4:" in result.stdout, result.stdout
    flagged("ini continuation comment", "config.ini",
            ["key = value \\", "  # interim"])
    clean("systemd continuation value", "contrib/x.service",
          ["ExecStart=/bin/echo \\", "  arg # for now"])
    # A stdin diff adding a symlink or gitlink scans no
    # content, as in git mode.
    expect("stdin symlink", run_stdin(
        "diff --git a/link.rs b/link.rs\n"
        "new file mode 120000\n"
        "--- /dev/null\n+++ b/link.rs\n"
        "@@ -0,0 +1,1 @@\n+// for now\n"), 0)
    expect("stdin gitlink", run_stdin(
        "diff --git a/sub b/sub\n"
        "new file mode 160000\n"
        "--- /dev/null\n+++ b/sub\n"
        "@@ -0,0 +1,1 @@\n+// for now\n"), 0)
    expect("stdin mode change to symlink", run_stdin(
        "diff --git a/link.rs b/link.rs\n"
        "old mode 100644\nnew mode 120000\n"
        "--- a/link.rs\n+++ b/link.rs\n"
        "@@ -1,1 +1,1 @@\n-// pin\n+// for now\n"), 0)
    # Adjacent kinds of the declared families scan: Perl,
    # Python stubs, node and perl shebangs, shell dotfiles.
    flagged("perl script", "tool.pl", ["# Interim."])
    flagged("perl module", "Tool.pm", ["# Interim."])
    clean("perl string", "tool.pl", ['my $s = "# for now";'])
    clean("perl quote operator", "tool.pl",
          ["my $s = q{# for now};"])
    clean("perl regex", "tool.pl", ["$s =~ /# for now/;"])
    clean("perl substitution", "tool.pl",
          ["$s =~ s/# for now/x/;"])
    clean("perl last index", "tool.pl",
          ["my $n = $#items; # The count."])
    flagged("perl division comment", "tool.pl",
            ["my $x = $a / $b; # interim"])
    result = run_stdin(diff("tool.pl", [
        "print <<EOF;", "# for now", "EOF", "# interim"]))
    expect("perl heredoc", result, 1)
    assert "tool.pl:4:" in result.stdout, result.stdout
    assert "tool.pl:2:" not in result.stdout, result.stdout
    clean("perl pod", "tool.pl",
          ["=head1 NAME", "Interim for now.", "=cut"])
    flagged("python stub", "tool.pyi", ["# Interim."])
    flagged("node shebang", "tool",
            ["#!/usr/bin/env node", "// Interim."])
    flagged("node env option shebang", "tool",
            ["#!/usr/bin/env -S node --flag", "// Interim."])
    flagged("perl shebang", "tool",
            ["#!/usr/bin/perl", "# Interim."])
    for name in (".bashrc", ".zshrc", ".profile",
                 ".bash_profile", ".zprofile"):
        flagged("shell dotfile " + name, name, ["# Interim."])
    flagged("cjs file", "app.cjs", ["// Interim."])
    flagged("mts file", "app.mts", ["// Interim."])
    flagged("htm file", "page.htm", ["<!-- Interim. -->"])
    # A string-dense line and a long comment run scan in
    # linear time; the run still reports each line once.
    clean("string dense line", "src/lib.rs",
          ['let s = "x"; ' * 10000])
    result = run_stdin(diff(
        "src/lib.rs",
        ["// until the fix is published."] * 2000))
    expect("long until run", result, 1)
    assert result.stdout.count("until published:") == 2000, \
        result.stdout[:200]

    # Malformed stdin is an error, empty stdin is clean.
    expect("stdin garbage", run_stdin("not a diff\n+// Interim\n"),
           2)
    expect("stdin empty", run_stdin(""), 0)
    # A plain unified diff parses; +++ / --- inside a hunk
    # are content bounded by the hunk counts, and a malformed
    # or truncated hunk is an error.
    expect("stdin plain diff", run_stdin(
        "--- a/lib.rs\n+++ b/lib.rs\n@@ -0,0 +1,1 @@\n"
        "+// interim\n"), 1)
    expect("stdin hunk content headers", run_stdin(
        "--- a/lib.rs\n+++ b/lib.rs\n@@ -1,1 +1,1 @@\n"
        "--- old\n+++ // interim\n"), 1)
    expect("stdin nonsense hunk", run_stdin(
        "@@ nonsense\n+// interim\n"), 2)
    expect("stdin truncated hunk", run_stdin(
        "--- a/lib.rs\n+++ b/lib.rs\n@@ -1,2 +1,2 @@\n"
        " fn f() {}\n"), 2)
    expect("stdin hunk without header", run_stdin(
        "@@ -1,1 +1,1 @@\n+// interim\n"), 2)
    expect("stdin deleted file", run_stdin(
        "diff --git a/lib.rs b/lib.rs\n--- a/lib.rs\n"
        "+++ /dev/null\n@@ -1,1 +0,0 @@\n-// interim\n"), 0)

    # Git mode scans the head file: a phrase completed by the
    # added line and a bare line edited inside an existing
    # block comment both fail. The worktree gate covers
    # uncommitted and untracked files; tree mode covers
    # untracked files and skips deleted tracked paths.
    # Quoted filenames (space, non-ASCII, tab, newline) parse
    # in both modes.
    with tempfile.TemporaryDirectory() as tmp:
        def git(*args):
            subprocess.run(["git", "-C", tmp, *args], check=True,
                           capture_output=True, text=True)

        def write(path, text):
            full = os.path.join(tmp, path)
            os.makedirs(os.path.dirname(full), exist_ok=True)
            with open(full, "w", encoding="utf-8") as handle:
                handle.write(text)

        def run(*args):
            return subprocess.run([sys.executable, SCRIPT, *args],
                                  cwd=tmp, capture_output=True,
                                  text=True, check=False)

        git("init", "-q")
        git("config", "user.email", "test@example.invalid")
        git("config", "user.name", "test")
        write("lib.rs", "// For\n/*\n   The pin.\n */\n")
        write("page.html", "<!--\n   The markup.\n -->\n")
        write("site.css", "/*\n   The colours.\n */\n")
        git("add", ".")
        git("commit", "-qm", "base")
        write("lib.rs",
              "// For\n// now, keep both.\n/*\n"
              "   Interim pin.\n */\n")
        write("page.html", "<!--\n   Interim markup.\n -->\n")
        write("site.css", "/*\n   Interim colours.\n */\n")
        git("commit", "-qam", "narration")
        expect("git context-first and middles",
               run("HEAD~1", "HEAD"), 1)
        result = run("HEAD~1", "HEAD")
        for name in ("lib.rs:2:", "lib.rs:4:", "page.html:2:",
                     "site.css:2:"):
            assert name in result.stdout, result.stdout
        write("lib.rs", "// The pin.\n")
        write("page.html", "<p>x</p>\n")
        write("site.css", "a { color: red; }\n")
        git("commit", "-qam", "clean")
        # Uncommitted tracked change plus untracked file.
        write("lib.rs", "// The pin.\n// Interim pin.\n")
        write("new.rs", "// Interim module.\n")
        expect("worktree gate uncommitted", run("--worktree",
                                                "HEAD"), 1)
        expect("tree untracked", run("--tree"), 1)
        write("lib.rs", "// The pin.\n")
        expect("worktree gate untracked only",
               run("--worktree", "HEAD"), 1)
        os.remove(os.path.join(tmp, "new.rs"))
        expect("worktree gate clean", run("--worktree", "HEAD"), 0)
        # A deleted tracked file does not abort the tree scan.
        os.remove(os.path.join(tmp, "page.html"))
        expect("tree deleted tracked", run("--tree"), 0)
        git("checkout", "--", "page.html")
        # Quoted filenames in git and tree modes.
        names = ["my file.rs", "café.rs", "tab\tname.rs",
                 "new\nline.rs"]
        for name in names:
            write(name, "// Interim pin.\n")
        git("add", ".")
        git("commit", "-qm", "quoted names")
        result = run("HEAD~1", "HEAD")
        expect("git quoted filenames", result, 1)
        for name in names:
            assert f"{name}:1:" in result.stdout, result.stdout
        result = run("--tree")
        expect("tree quoted filenames", result, 1)
        for name in names:
            assert f"{name}:1:" in result.stdout, result.stdout

    # Tree and worktree scans never follow a symlink to a
    # file outside the tree.
    with tempfile.TemporaryDirectory() as tmp:
        def git(*args):
            subprocess.run(["git", "-C", tmp, *args], check=True,
                           capture_output=True, text=True)

        git("init", "-q")
        git("config", "user.email", "test@example.invalid")
        git("config", "user.name", "test")
        with open(os.path.join(tmp, "lib.rs"), "w",
                  encoding="utf-8") as handle:
            handle.write("// The pin.\n")
        outside_dir = tempfile.mkdtemp()
        outside = os.path.join(outside_dir, "outside.py")
        with open(outside, "w", encoding="utf-8") as handle:
            handle.write("# interim outside comment\n")
        os.symlink(outside, os.path.join(tmp, "link.py"))
        git("add", "lib.rs", "link.py")
        git("commit", "-qm", "base")
        result = subprocess.run(
            [sys.executable, SCRIPT, "--tree"], cwd=tmp,
            capture_output=True, text=True, check=False)
        expect("tree symlink skipped", result, 0)
        result = subprocess.run(
            [sys.executable, SCRIPT, "--worktree", "HEAD"],
            cwd=tmp, capture_output=True, text=True, check=False)
        expect("worktree symlink skipped", result, 0)

    # The worktree gate reads the index blob: a staged line
    # restored clean in the worktree still fails. A gitlink
    # bump is not a blob in any mode, a form feed does not
    # shift added-line numbers, and a multiplication
    # continuation is code in full-file modes (the stdin
    # fallback above stays stdin-only). An unreadable file
    # is an error, not a pass.
    with tempfile.TemporaryDirectory() as tmp:
        def git(*args):
            subprocess.run(["git", "-C", tmp, *args], check=True,
                           capture_output=True, text=True)

        def write(path, text):
            with open(os.path.join(tmp, path), "w",
                      encoding="utf-8") as handle:
                handle.write(text)

        def run(*args):
            return subprocess.run([sys.executable, SCRIPT, *args],
                                  cwd=tmp, capture_output=True,
                                  text=True, check=False)

        git("init", "-q")
        git("config", "user.email", "test@example.invalid")
        git("config", "user.name", "test")
        write("x.py", "# The pin.\n")
        git("add", ".")
        git("commit", "-qm", "base")
        write("x.py", "# interim pin\n")
        git("add", "x.py")
        write("x.py", "# The pin.\n")
        expect("worktree staged only",
               run("--worktree", "HEAD"), 1)
        git("reset", "-q", "--hard", "HEAD")
        # A gitlink whose object is absent locally, as a
        # submodule bump presents in CI.
        absent = "1" * 40
        git("update-index", "--add", "--cacheinfo",
            f"160000,{absent},sub")
        expect("worktree staged gitlink",
               run("--worktree", "HEAD"), 0)
        git("commit", "-qm", "bump submodule")
        expect("git gitlink bump", run("HEAD~1", "HEAD"), 0)
        expect("tree gitlink", run("--tree"), 0)
        write("lib.rs", "// The pin.\f// More.\n")
        git("add", "lib.rs")
        git("commit", "-qm", "form feed")
        with open(os.path.join(tmp, "lib.rs"), "a",
                  encoding="utf-8") as handle:
            handle.write("// interim pin\n")
        expect("worktree form feed", run("--worktree", "HEAD"),
               1)
        git("commit", "-qam", "interim")
        expect("git form feed", run("HEAD~1", "HEAD"), 1)
        expect("tree form feed", run("--tree"), 1)
        write("lib.rs", "let x = a\n    * interim;\n")
        expect("tree multiplication continuation",
               run("--tree"), 0)
        expect("worktree multiplication continuation",
               run("--worktree", "HEAD"), 0)
        git("commit", "-qam", "deref")
        expect("git multiplication continuation",
               run("HEAD~1", "HEAD"), 0)
        if os.geteuid() != 0:
            os.chmod(os.path.join(tmp, "lib.rs"), 0)
            expect("tree unreadable", run("--tree"), 2)
            expect("worktree unreadable",
                   run("--worktree", "HEAD"), 2)
            os.chmod(os.path.join(tmp, "lib.rs"), 0o644)

    print("check-narration-comments tests passed")


if __name__ == "__main__":
    main()
