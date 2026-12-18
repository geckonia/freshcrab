#!/usr/bin/env python3
"""Fail when a diff adds a storytelling comment.

Comments state current fact and why, short. State commentary and
process stories belong in the pull-request body, so added comment
lines matching the narration patterns below fail the check. Only
added lines count, and only the comment part of a line: string
literals are blanked by the lexer before the comment is located,
so pattern words inside strings pass. Hyphenated naming
compounds and URL tokens are names, like underscore
identifiers, and pass; the bare words in prose fail. Consecutive comment lines
are also checked joined (a blank line between comment lines does
not break the join; a code line does, as does code after a
comment or code before a comment that follows a full-line
comment; consecutive trailing comments join as a column), and
a hyphen-wrapped word split over lines matches dehyphenated.
Delimiters are stripped before matching; findings quote the
original comment text.

Usage:
    check-narration-comments.py BASE [HEAD]
    check-narration-comments.py --worktree [BASE]
    check-narration-comments.py --stdin
    check-narration-comments.py --tree

The first form diffs BASE...HEAD with git (HEAD defaults to
HEAD) and scans the head version of each changed file, so a
phrase completed by an added line, or a bare line edited inside
an existing block comment, still matches; only findings touching
an added line are reported. The second form is the local gate:
BASE (default origin/main) against the worktree, index, and
untracked files. The third reads a unified diff from standard
input and seeds the lexer from the context lines the diff
carries, so a diff with no context around an edit inside a long
block comment can miss that edit; hunk counts bound each hunk,
and a malformed or truncated hunk is an error. The fourth
checks every comment in the tracked and untracked tree,
skipping deleted tracked paths and symlinks. Exit 0 is clean,
1 is a finding, 2 is a usage, git, or malformed-input error.

Scope: the comment syntaxes of the languages in the tree plus
the declared extension sets below; a file whose name or
extension is not declared (Makefile.am, a *.yaml.j2 template)
is not scanned. Prose files and generated assets (man pages,
shell completions) are out of scope, as are JSX text,
raw-text and RCDATA element bodies in HTML (script, style,
textarea, title), HTML bogus comments and
processing instructions, embedded shell in YAML block scalars,
string-interpolation and command-substitution bodies outside
JS template literals (comments inside a Python f-string
interpolation included), a regex literal after a bare Ruby
method name the lexer does not know, a heredoc inside nested
subshell parentheses, and comment markers inside regex
literals that the previous-token heuristic reads as division.
Heredoc bodies are literal text in shell, Ruby, Dockerfile
RUN/COPY, spec shell sections, and make recipes under
.ONESHELL or a backslash continuation. In shell, a shift in
an assignment subscript, a compound-assignment subscript, or
a ${ } expansion queues no heredoc, and a heredoc in a
command substitution inside an expansion queues its body.
YAML anchor and tag properties before a block scalar
indicator read as part of the header. Swift raw strings and
regex literals, Ruby percent literals with nested paired
delimiters, XML CDATA sections and processing instructions,
and HTML textarea/title RCDATA and script/style raw text are
literal text. A Ruby heredoc after a
method name outside the common output, raise, and return
forms, and a make heredoc in a plain recipe, are read as host
syntax. Dockerfile, systemd unit, gitignore, ini, and spec
comments are full-line only, matching those parsers; a comment
line inside a systemd or ini continuation is a comment and the
continuation persists past it. A spec comment line scans
wherever it sits, %description included.
Extensionless files are read by their shebang, and shell
dotfiles (.bashrc, .zshrc, .profile) by name.
"""

import bisect
import os
import re
import subprocess
import sys

# A span that may cross clauses but not a sentence end; a dot
# between digits is a version number, not a sentence end.
_SPAN = r"(?:[^.]|\.(?=\d)|(?<=\d)\.)"
_PROCESS = (r"fix|patch|change|update|release|version|crate|image"
            r"|upstream|feature|watcher|daemon|pull request|pr")
# Each pattern is (label, regex). The regexes stay narrow: domain
# vocabulary sharing a word with a pattern (a temporary directory,
# a lock being released, a submission landing) states a current
# fact and passes. Guards in pattern_matches drop runtime senses
# of released/lands/published/merged/ships.
PATTERNS = [
    ("red on purpose",
     re.compile(r"\bred on purpose\b|\bintentionally red\b"
                r"|\bstays? red\b|\bkept red\b|\bremains? red\b"
                r"|\bkeep(?:s|ing)? (?:it |this )?red\b"
                r"|\bred until\b"
                r"|\bfail(?:s|ing)? on purpose\b", re.I)),
    ("green once merged",
     re.compile(r"\b(?:go|goes|going|turn|turns|turning|becomes?)"
                r" green (?:once|when|after)\b"
                r"|\bgreen (?:once|when|after)\b" + _SPAN +
                r"{0,40}?\b(?P<verb>merged|published|released"
                r"|lands|ships|merge|release)\b", re.I)),
    ("until published",
     re.compile(r"\buntil\b(?P<span>" + _SPAN + r"{0,120}?)\b"
                r"(?P<verb>published|merged|landed|lands|merges"
                r"|publishes|releases)\b",
                re.I)),
    ("until ships",
     re.compile(r"\buntil\b(?P<span>" + _SPAN + r"{0,80}?)\b"
                r"(?P<verb>ships)\b", re.I)),
    ("until released",
     re.compile(r"\buntil\b(?P<span>" + _SPAN + r"{0,120}?)\b"
                r"(?P<verb>released)\b", re.I)),
    ("once published",
     re.compile(r"\b(?:once|when)(?P<span>\s" + _SPAN +
                r"{0,79}?\s)\b(?P<verb>published|merged|lands"
                r"|merges)\b"
                r"|\b(?:once|when) "
                r"(?P<bare>published|merged)\b", re.I)),
    ("once ships",
     re.compile(r"\b(?:once|when)(?P<span>\s" + _SPAN +
                r"{0,79}?\s)\b(?P<verb>ships)\b", re.I)),
    ("once released",
     re.compile(r"\b(?:once|when)(?P<span>\s" + _SPAN +
                r"{0,79}?\s)\b(?P<verb>released)\b"
                r"|\b(?:once|when) "
                r"(?P<bare>released)\b", re.I)),
    ("for now", re.compile(r"\bfor[ -]now\b", re.I)),
    ("interim", re.compile(r"\binterim\b", re.I)),
    ("workaround",
     re.compile(r"\bworkaround\b|\bwork-around\b"
                r"|\b(?:a|the|this) work around\b", re.I)),
    ("temporary fix",
     re.compile(r"\b(?:temporary|short[ -]term)[ -](?:fix|hack"
                r"|workaround|work-around|solution|measure|pin"
                r"|dependency|dep|shim|stub|branch|patch|change"
                r"|version|release|code|path|flag|gate|check|skip"
                r"|bypass|override|exception)\b"
                r"|\btemporarily (?:pin|pinned|skip|disable"
                r"|bypass|allow|keep|hold|use|using|fix|hack)\b",
                re.I)),
    ("process story",
     re.compile(r"\b(?:this|next|previous|follow[ -]up) "
                r"(?:PR|pull[ -]request)\b"
                r"|\b(?:PR|pull[ -]request)\s*#?\s*[0-9]+\b"
                r"|\bstop[ -]?gap (?:fix|measure|solution|unit|pin|hack"
                r"|workaround|branch|change)\b"
                r"|\b(?:is|as) a stop[ -]?gap\b", re.I)),
    # Removal tied to a process event; removal on a runtime
    # condition states behaviour and passes.
    ("removal condition",
     re.compile(r"\b(?:remove|drop|delete|revert)"
                r"(?: (?:this|it|that)"
                r"| the (?:(?!(?:once|when|after)\b)\w+ ){0,2}?\w+"
                r"| [\w.-]+)?"
                r" (?:once|when|after)\b(?P<span>" + _SPAN +
                r"{0,80}?)"
                r"\b(?P<verb>merged|published|released|lands"
                r"|merges|ships|upstream|merge|release)\b"
                r"|\b(?:will be|can be|to be) "
                r"(?:removed|dropped|deleted)"
                r" (?:once|when|after)\b(?P<span2>" + _SPAN +
                r"{0,80}?)"
                r"\b(?P<verb2>merged|published|released|lands"
                r"|merges|ships|upstream|merge|release)\b"
                r"|\b(?:once|when|after)\b(?P<span3>" + _SPAN +
                r"{0,80}?)"
                r"\b(?P<verb3>merged|published|released|lands"
                r"|merges|ships)\b" + _SPAN + r"{0,40}?,?\s*"
                r"(?:remove|drop|delete|revert)\b", re.I)),
]

# Runtime senses of the process verbs. A released lock, lease,
# connection, or pronoun antecedent is runtime semantics; a
# request, verdict, or submission landing is runtime arrival; a
# message being published is pub/sub. The guards skip a match
# whose span names one and no process noun.
_RUNTIME_RELEASED = re.compile(
    r"\b(?:lock|mutex|lease|permit|semaphore|guard|reservation"
    r"|claim|connection|handle|resource|socket|session|slot"
    r"|buffer|channel|subscription|reference|port|device|thread"
    r"|taken|held|acquired|owned|one)\b", re.I)
_RUNTIME_LANDS = re.compile(
    r"\b(?:request|verdict|sidecar|submission|message|packet"
    r"|event|response|webhook|callback|spawn|result|data|row"
    r"|record|entry|upload|download|notification|signal|job"
    r"|task|queue|batch|entries)\b", re.I)
_RUNTIME_PUBLISHED = re.compile(
    r"\b(?:message|event|notification|record|row|entry|metric"
    r"|result|data)\b", re.I)
_PROCESS_WORDS = re.compile(r"\b(?:" + _PROCESS + r")\b", re.I)
_PRONOUN_SPAN = re.compile(
    r"^\s*(?:it|this|that|one)?\s*(?:is|are|was|were|gets)?\s*$",
    re.I)
_RUNTIME_SHIPS = re.compile(
    r"\b(?:order|shipment|parcel|delivery)\b", re.I)
# A bare condition (`keep both once merged`) is narration
# only with process context before it; a runtime subject
# (`the head blocks verification once merged`) states
# behaviour.
_PROCESS_CONTEXT = re.compile(
    r"\b(?:keep|keeps|hold|holds|drop|remove|delete|revert"
    r"|pin|pinned|gate|check|red|green|stay|stays|remain"
    r"|remains|both|temporary|interim|workaround)\b", re.I)
_SENTENCE_SPLIT = re.compile(r"[.;]")
_TRIGGER_SPLIT = re.compile(r"\b(?:once|when|after)\b", re.I)
_AUX_END = re.compile(r"\b(?:is|are|gets|get|be|been)\s*$")
_PAST_AUX_END = re.compile(r"\b(?:was|were|has|have|had)\s*$")
_PRONOUN_WORD = re.compile(r"\b(?:it|this|that|one)\b", re.I)
_RUNTIME_WAIT = re.compile(
    r"\b(?:blocks|waits|wakes|sleeps|pauses)\b", re.I)
_TRANSITIVE_AFTER = re.compile(r"\s+(?:it|them|the|a|an)\b")
_INTO_AFTER = re.compile(r"\s+into\s+(\w+)")
_BARE_PROCESS_AFTER = re.compile(
    r"\b(?:remove|drop|delete|revert|keep|pin|pinned|gate"
    r"|red|green)\b", re.I)
_RUNTIME_BY_VERB = {
    "released": _RUNTIME_RELEASED,
    "lands": _RUNTIME_LANDS, "merges": _RUNTIME_LANDS,
    "merged": _RUNTIME_LANDS, "landed": _RUNTIME_LANDS,
    "published": _RUNTIME_PUBLISHED,
    "ships": _RUNTIME_SHIPS,
}


def pattern_matches(text):
    for label, pattern in PATTERNS:
        for match in pattern.finditer(text):
            groups = match.groupdict()
            span = (groups.get("span") or groups.get("span2")
                    or groups.get("span3") or "")
            verb = (groups.get("verb") or groups.get("verb2")
                    or groups.get("verb3")
                    or groups.get("bare") or "").lower()
            before = text[max(0, match.start() - 80):
                          match.start()]
            before = _SENTENCE_SPLIT.split(before)[-1]
            if groups.get("bare") \
                    and not label.startswith("green"):
                # A sentence-initial bare verb is runtime
                # (`once released, the waiters wake`; `when
                # published, subscribers wake`) unless the
                # following clause carries process context
                # (`once published, keep both`); a mid-sentence
                # bare form needs process context before it.
                if not before.strip():
                    after = _SENTENCE_SPLIT.split(
                        text[match.end():match.end() + 80])[0]
                    if not _BARE_PROCESS_AFTER.search(after):
                        continue
                elif not _PROCESS_CONTEXT.search(before):
                    continue
            if verb in _RUNTIME_BY_VERB \
                    and _PRONOUN_SPAN.match(span):
                # The runtime subject sits before the trigger:
                # `drop the request once it lands`.
                subject = before
                if label == "removal condition":
                    subject = _TRIGGER_SPLIT.split(
                        match.group(0))[0]
                if _RUNTIME_BY_VERB[verb].search(subject) \
                        and not _PROCESS_WORDS.search(subject):
                    continue
            if verb in ("published", "merged", "landed",
                        "released") \
                    and span.strip() \
                    and not label.startswith("green") \
                    and not _AUX_END.search(span):
                # Adjective and active senses ("the released
                # version", "the hook has released it", "when
                # the release was published") state a fact; the
                # narration shape is the passive condition. A
                # process subject without a past auxiliary
                # (`until the fix published`), a pronoun
                # subject (`once it merged`), and single-letter
                # split tokens (`until a b c published`) are
                # that shape without the auxiliary.
                tokens = span.split()
                if not ((_PROCESS_WORDS.search(span)
                         and not _PAST_AUX_END.search(span))
                        or _PRONOUN_SPAN.match(span)
                        or (len(tokens) > 1 and all(
                            len(token) == 1
                            for token in tokens))):
                    continue
            if verb == "released":
                if not span.strip() and _RUNTIME_WAIT.search(
                        before) \
                        and not _PROCESS_CONTEXT.search(before):
                    continue
                if _PRONOUN_SPAN.match(span) and \
                        _PRONOUN_WORD.search(span):
                    continue
                if _RUNTIME_RELEASED.search(span) \
                        and not _PROCESS_WORDS.search(span):
                    continue
                # "The lock (when one was taken) is released":
                # the runtime noun sits before the match.
                before = text[max(0, match.start() - 30):
                              match.start()]
                if _RUNTIME_RELEASED.search(before) \
                        and not _PROCESS_WORDS.search(span):
                    continue
            elif verb in ("lands", "merges", "publishes",
                          "releases"):
                if len(span) > 48 or "," in span or ";" in span:
                    # The landing clause is the short subject
                    # span; a long span crossed other clauses.
                    continue
                if _TRANSITIVE_AFTER.match(
                        text[match.end():match.end() + 32]):
                    # Transitive landing is runtime arrival
                    # ("classification lands it in the tier").
                    continue
                if not (_PROCESS_WORDS.search(span)
                        or _PRONOUN_WORD.search(span)
                        or any(char.isdigit() for char in span)):
                    continue
                if _RUNTIME_LANDS.search(span) \
                        and not _PROCESS_WORDS.search(span):
                    continue
            elif verb == "published":
                if _RUNTIME_PUBLISHED.search(span) \
                        and not _PROCESS_WORDS.search(span):
                    continue
            elif verb in ("merged", "landed"):
                # Merging into a data structure is runtime;
                # merging into main/upstream is a process event.
                after = _INTO_AFTER.match(
                    text[match.end():match.end() + 32])
                if after and after.group(1).lower() not in (
                        "main", "master", "upstream", "trunk"):
                    continue
            elif verb == "ships":
                # A version or fix shipping is a process event;
                # an order shipping is domain vocabulary.
                if not (_PROCESS_WORDS.search(span)
                        or any(char.isdigit() for char in span)
                        or _PRONOUN_WORD.search(span)):
                    continue
            yield label, match


# Kinds are lexer families; the extension sets declare which
# files each family reads.
SLASH_EXTS = {
    "rs": "rust", "c": "c", "h": "c", "cc": "c", "cpp": "c",
    "cxx": "c", "hpp": "c", "hh": "c", "hxx": "c",
    "js": "js", "mjs": "js", "cjs": "js", "ts": "js",
    "mts": "js", "cts": "js",
    "go": "go", "java": "java", "kt": "kotlin", "kts": "kotlin",
    "scala": "kotlin", "swift": "swift", "proto": "slash",
    "jsonc": "slash", "scss": "scss", "less": "scss",
}
HASH_EXTS = {
    "py": "python", "pyi": "python", "toml": "toml",
    "rb": "ruby", "pl": "perl", "pm": "perl",
    "awk": "awk", "spec": "spec",
}
SHELL_EXTS = {"sh", "bash", "zsh", "fish"}
YAML_EXTS = {"yml", "yaml"}
SYSTEMD_EXTS = {
    "service", "timer", "socket", "mount", "automount", "path",
    "slice", "scope", "target", "swap", "device", "nspawn",
    "container", "volume", "network", "kube", "pod", "build",
    "image",
}
INI_EXTS = {"conf", "cfg", "ini"}
BLOCK_ONLY_EXTS = {"css"}
HTML_EXTS = {"html": "html", "htm": "html",
             "xml": "xml", "svg": "xml",
             "xhtml": "xml"}
SKIP_EXTS = {"md", "txt", "lock", "json", "rst", "adoc", "jsx",
             "tsx"}
SKIP_PREFIXES = ("man/", "completions/")


_DOTFILE_KINDS = {
    ".bashrc": "shell-bash", ".bash_profile": "shell-bash",
    ".bash_login": "shell-bash", ".bash_logout": "shell-bash",
    ".envrc": "shell-bash",
    ".zshrc": "shell-zsh", ".zprofile": "shell-zsh",
    ".zlogin": "shell-zsh", ".zlogout": "shell-zsh",
    ".zshenv": "shell-zsh",
    ".profile": "shell-sh", ".kshrc": "shell-sh",
    ".mkshrc": "shell-sh",
}


def comment_kind(path):
    if path.startswith(SKIP_PREFIXES):
        return None
    name = path.rsplit("/", 1)[-1]
    lower = name.lower()
    if lower in ("dockerfile", "containerfile") \
            or lower.startswith(("dockerfile.", "containerfile.")) \
            or lower.endswith((".dockerfile", ".containerfile")):
        return "docker"
    if lower in ("makefile", "gnumakefile"):
        return "make"
    if lower in (".gitignore", ".dockerignore"):
        return "gitignore"
    if lower in _DOTFILE_KINDS:
        return _DOTFILE_KINDS[lower]
    ext = name.rsplit(".", 1)[-1].lower() if "." in name[1:] else ""
    if ext in SKIP_EXTS or ext.isdigit():
        return None
    if ext in SLASH_EXTS:
        return SLASH_EXTS[ext]
    if ext in HASH_EXTS:
        return HASH_EXTS[ext]
    if ext in SHELL_EXTS:
        return "shell-" + ext
    if ext in YAML_EXTS:
        return "yaml"
    if ext in SYSTEMD_EXTS:
        return "systemd"
    if ext in INI_EXTS:
        return "ini"
    if ext in BLOCK_ONLY_EXTS:
        return "css"
    if ext in HTML_EXTS:
        return HTML_EXTS[ext]
    if ext == "mk":
        return "make"
    return None


def shebang_kind(line):
    if not line.startswith("#!"):
        return None
    words = line[2:].strip().split()
    if not words:
        return None
    prog = words[0].rsplit("/", 1)[-1]
    if prog == "env":
        rest = words[1:]
        while rest:
            word = rest[0]
            if word in ("-u", "--unset", "-C", "--chdir"):
                rest = rest[2:]
            elif word.startswith("-") or "=" in word:
                rest = rest[1:]
            else:
                break
        if not rest:
            return None
        prog = rest[0].rsplit("/", 1)[-1]
    prog = re.sub(r"[0-9.]+$", "", prog)
    if prog in SHELL_EXTS:
        return "shell-" + prog
    if prog == "python":
        return "python"
    if prog == "ruby":
        return "ruby"
    if prog == "perl":
        return "perl"
    if prog in ("node", "nodejs", "deno", "bun"):
        return "js"
    if prog in ("awk", "gawk", "mawk"):
        return "awk"
    return None


# Lexer state is a dict carried across lines: an open block or
# HTML comment, an open string (terminator plus escape rule), a
# heredoc queue, a YAML block scalar, a Ruby =begin block, or an
# HTML tag. scan_line returns (comments, state, comment_line);
# each comment is (text, start, end) with its span in the line,
# so the join logic sees code before, between, and after
# comments without searching the line for comment text.
def _string_end(line, i, terminator, escape):
    # Index just past the terminator, or None if the string
    # continues past the line. escape: backslash escapes the
    # next character; a doubled terminator is an escaped quote
    # (SQL/YAML single-quote style) when escape is "double".
    while i < len(line):
        if escape is True and line[i] == "\\":
            i += 2
            continue
        if line.startswith(terminator, i):
            if escape == "double" and line.startswith(
                    terminator * 2, i):
                i += 2 * len(terminator)
                continue
            return i + len(terminator)
        i += 1
    return None


def _continues(line, escape):
    # A single-line string kind still spans lines when the line
    # ends in an unescaped backslash (line continuation).
    if escape is not True:
        return False
    stripped = line.rstrip("\r\n")
    count = len(stripped) - len(stripped.rstrip("\\"))
    return count % 2 == 1


# String forms that may span lines without a continuation.
_MULTILINE_TERMINATORS = {'"""', "'''", "`"}


def _open_string(line, i, terminator, escape, multiline=False,
                 start=None):
    # start is where the content begins when the opener is
    # not the terminator (a raw string's prefix and quote).
    end = _string_end(
        line, i + len(terminator) if start is None else start,
        terminator, escape)
    if end is not None:
        return end, None
    if multiline or terminator in _MULTILINE_TERMINATORS \
            or _continues(line, escape):
        return len(line), {"mode": "string",
                           "terminator": terminator,
                           "escape": escape}
    # Unterminated on the line: the rest is string content, and
    # the next line starts fresh.
    return len(line), None


def _block_scan(line, i, depth, nested):
    # Scan block-comment content from i at the given depth.
    # Returns (segment, next_index, depth); depth 0 means the
    # comment closed on this line.
    start = i
    while i < len(line):
        if nested and line.startswith("/*", i):
            depth += 1
            i += 2
        elif line.startswith("*/", i):
            depth -= 1
            i += 2
            if depth == 0:
                return line[start:i], i, 0
        else:
            i += 1
    return line[start:], len(line), depth


def _regex_end(line, i):
    # End of a /.../ regex literal starting at i, honouring
    # escapes and character classes, or None.
    i += 1
    in_class = False
    while i < len(line):
        char = line[i]
        if char == "\\":
            i += 2
            continue
        if char == "[":
            in_class = True
        elif char == "]":
            in_class = False
        elif char == "/" and not in_class:
            return i + 1
        i += 1
    return None


_REGEX_PREV = set("(,=:[!&|?{};+-*%<>^~")


def _word_before(line, i):
    # The identifier ending at i, from a bounded suffix: a
    # longer run is not a keyword the lexer knows, so the
    # scan stops and the run's tail is the answer's shape.
    j = i
    while j > 0 and i - j < 32 and (line[j - 1] == "_"
                                    or line[j - 1].isalnum()):
        j -= 1
    return line[j:i]


def _ident_char_before(line, i):
    return i > 0 and (line[i - 1] in "_$"
                      or line[i - 1].isalnum())


def _regex_allowed(line, i, extra=()):
    # A slash opens a regex literal only where a value is
    # expected: after an operator or a keyword, not after a
    # value (division). The lookbehind is a bounded suffix,
    # so a string-dense line scans in linear time.
    j = i - 1
    while j >= 0 and line[j].isspace():
        j -= 1
    if j < 0:
        return True
    if line[j] in "+-" and j > 0 and line[j - 1] == line[j]:
        # Postfix ++/-- is a value: x++ / 2 is division.
        return False
    if j >= 2 and line[j - 2:j + 1] == "...":
        return True
    if line[j] == ")":
        # Statement position after a control paren takes a
        # regex (if (x) /re/.test(y)); a call result divided
        # by a value does not. The matching paren search is
        # bounded; a longer condition reads as a call result.
        depth = 0
        k = j
        while k >= 0 and j - k < 1024:
            if line[k] == ")":
                depth += 1
            elif line[k] == "(":
                depth -= 1
                if depth == 0:
                    break
            k -= 1
        if k < 0 or j - k >= 1024:
            return False
        return _word_before(line, _skip_space_back(line, k)) in (
            "if", "while", "for", "with")
    if line[j] in _REGEX_PREV:
        return True
    return _word_before(line, j + 1) in (
        "return", "case", "typeof", "instanceof", "throw",
        "default", "in", "of", "new", "delete",
        "void", "yield", "await", "else", "do", *extra)


def _skip_space_back(line, i):
    while i > 0 and line[i - 1].isspace():
        i -= 1
    return i


_RUST_RAW = re.compile(r'(?:br|cr|r)(#*)"')
_SWIFT_RAW = re.compile(r'(#+)("""|")')
_SWIFT_RAW_REGEX = re.compile(r"(#+)/")
_RUST_CHAR = re.compile(r"'(?:\\.|[^'\\])'")
_RUST_STRING = re.compile(r'(?:b|c)?"')
_C_RAW = re.compile(r'(?:u8|u|U|L)?R"([^()\s\\]{0,16})\(')


def _ident_before(line, i, keywords=()):
    # An identifier directly before a string opener makes the
    # opener part of that identifier (a prefix the lexer does
    # not know, or juxtaposition), unless the identifier is a
    # keyword: return"..." opens a string.
    if not _ident_char_before(line, i):
        return False
    return _word_before(line, i) not in keywords


_RUST_KEYWORDS = {"return", "match", "if", "else", "while",
                  "in", "move", "async", "await", "unsafe"}
_PYTHON_KEYWORDS = {"return", "yield", "assert", "raise",
                    "and", "or", "not", "in", "is", "if",
                    "elif", "while", "await"}


def _slash_string(kind, line, i):
    # If a string or char literal starts at i, return
    # (next_index, state); else None. Matches read at i
    # directly: copying line[i:] per position is quadratic
    # on a string-dense line.
    if kind == "rust":
        match = _RUST_RAW.match(line, i)
        if match and not _ident_before(line, i, _RUST_KEYWORDS):
            terminator = '"' + match.group(1)
            return _open_string(line, i, terminator, False,
                                multiline=True,
                                start=match.end())
        match = _RUST_STRING.match(line, i)
        if match and not _ident_before(line, i, _RUST_KEYWORDS):
            return _open_string(line, match.end() - 1, '"',
                                True, multiline=True)
        if line.startswith("'", i):
            char = _RUST_CHAR.match(line, i)
            if char:
                return char.end(), None
        return None
    if kind == "c":
        match = _C_RAW.match(line, i)
        if match and not _ident_char_before(line, i):
            terminator = ")" + match.group(1) + '"'
            return _open_string(line, i, terminator, False,
                                multiline=True,
                                start=match.end())
        if line.startswith(('"', "'"), i):
            if line[i] == "'" and i > 0 and line[i - 1].isdigit():
                return None  # digit separator
            return _open_string(line, i, line[i], True)
        return None
    if kind == "go":
        if line.startswith("`", i):
            return _open_string(line, i, "`", False,
                                multiline=True)
        if line.startswith(('"', "'"), i):
            return _open_string(line, i, line[i], True)
        return None
    if kind == "java":
        if line.startswith('"""', i):
            return _open_string(line, i, '"""', True,
                                multiline=True)
        if line.startswith(('"', "'"), i):
            return _open_string(line, i, line[i], True)
        return None
    if kind == "swift":
        # Raw strings carry their hash count in the
        # terminator: #"..."#, ##"..."##, #"""..."""#.
        # Extended regex literals do the same: #/.../#.
        match = _SWIFT_RAW.match(line, i)
        if match:
            hashes, quotes = match.groups()
            return _open_string(
                line, i, quotes + hashes, False,
                multiline=True, start=match.end())
        match = _SWIFT_RAW_REGEX.match(line, i)
        if match:
            terminator = "/" + match.group(1)
            return _open_string(line, i, terminator, True,
                                multiline=True,
                                start=match.end())
        if line.startswith('"""', i):
            return _open_string(line, i, '"""', True,
                                multiline=True)
        if line.startswith('"', i):
            return _open_string(line, i, '"', True)
        if line.startswith("/", i) and not line.startswith(
                ("//", "/*"), i) and _regex_allowed(
                    line, i, extra=("guard", "where")):
            end = _regex_end(line, i)
            if end is not None:
                return end, None
        return None
    if kind == "kotlin":
        if line.startswith('"""', i):
            return _open_string(line, i, '"""', False,
                                multiline=True)
        if line.startswith(('"', "'"), i):
            return _open_string(line, i, line[i], True)
        return None
    if kind == "js":
        if line.startswith("`", i):
            return _scan_template(line, i + 1, [0])
        if line.startswith(('"', "'"), i):
            return _open_string(line, i, line[i], True)
        if line.startswith("/", i) and not line.startswith(
                ("//", "/*"), i) and _regex_allowed(line, i):
            end = _regex_end(line, i)
            if end is not None:
                return end, None
        return None
    if kind == "scss":
        if line.startswith(('"', "'"), i):
            return _open_string(line, i, line[i], True)
        return None
    # Plain slash kinds (proto, jsonc): double-quoted strings.
    if line.startswith('"', i):
        return _open_string(line, i, '"', True)
    return None


def _scan_template(line, i, stack, comment=False, string=None):
    # A JS template literal from i (just past the opening
    # backtick, stack [0]) or resumed at a line start with the
    # carried stack. Each stack frame is 0 in template text or
    # the brace depth inside ${ } interpolation, where code
    # and comments live. Returns (next_index, state, comments);
    # state is None when the literal closed on this line.
    comments = []
    while i < len(line):
        if comment:
            close = line.find("*/", i)
            if close == -1:
                comments.append((line[i:], i, len(line)))
                return len(line), {"mode": "template",
                                   "stack": stack,
                                   "comment": True}, comments
            comments.append((line[i:close + 2], i, close + 2))
            i = close + 2
            comment = False
            continue
        if string:
            end = _string_end(line, i, string, True)
            if end is None:
                return len(line), {"mode": "template",
                                   "stack": stack,
                                   "string": string}, comments
            i = end
            string = None
            continue
        if stack[-1] == 0:
            if line[i] == "\\":
                i += 2
                continue
            if line[i] == "`":
                stack.pop()
                i += 1
                if not stack:
                    return i, None, comments
                continue
            if line.startswith("${", i):
                stack[-1] = 1
                i += 2
                continue
            i += 1
            continue
        # Interpolation code.
        if line.startswith("/*", i):
            close = line.find("*/", i + 2)
            if close == -1:
                comments.append((line[i:], i, len(line)))
                return len(line), {"mode": "template",
                                   "stack": stack,
                                   "comment": True}, comments
            comments.append((line[i:close + 2], i, close + 2))
            i = close + 2
            continue
        if line.startswith("//", i):
            comments.append((line[i:], i, len(line)))
            return len(line), {"mode": "template",
                               "stack": stack}, comments
        if line[i] == "`":
            stack.append(0)
            i += 1
            continue
        if line[i] in "\"'":
            end = _string_end(line, i + 1, line[i], True)
            if end is None:
                return len(line), {"mode": "template",
                                   "stack": stack,
                                   "string": line[i]}, comments
            i = end
            continue
        if line[i] == "/" and _regex_allowed(line, i):
            end = _regex_end(line, i)
            if end is not None:
                i = end
                continue
        if line[i] == "{":
            stack[-1] += 1
        elif line[i] == "}":
            stack[-1] -= 1
        i += 1
    return len(line), {"mode": "template", "stack": stack}, \
        comments


def _scan_slash(kind, line, state, context_free=False):
    nested = kind in ("rust", "kotlin", "swift")
    comments = []
    i = 0
    comment_line = False
    if state and state.get("mode") == "block":
        segment, i, depth = _block_scan(line, 0, state["depth"],
                                        nested)
        comments.append((segment, 0, i))
        comment_line = True
        state = {"mode": "block", "depth": depth} if depth else None
        if depth:
            return comments, state, comment_line
    if state and state.get("mode") == "string":
        end = _string_end(line, 0, state["terminator"],
                          state["escape"])
        if end is None:
            return [], state, False
        i = end
        state = None
    if state and state.get("mode") == "template":
        i, state, found = _scan_template(
            line, 0, list(state["stack"]),
            comment=state.get("comment", False),
            string=state.get("string"))
        comments.extend(found)
        comment_line = bool(found)
        if state is not None:
            return comments, state, comment_line
    while i < len(line):
        if kind in ("scss", "css") \
                and line[i:i + 4].lower() == "url(" \
                and not _ident_char_before(line, i):
            # An unquoted url(...) is one token: a // or /*
            # inside it is address text, not a comment. A
            # quoted address goes through the string rule.
            j = i + 4
            while j < len(line) and line[j] in " \t":
                j += 1
            if j < len(line) and line[j] in "\"'":
                i += 4
                continue
            while j < len(line):
                if line[j] == "\\":
                    j += 2
                    continue
                if line[j] == ")":
                    break
                j += 1
            i = j + 1 if j < len(line) else len(line)
            continue
        if line.startswith("//", i) and kind != "css" \
                and not (kind == "scss" and i > 0
                         and line[i - 1] == ":"):
            comments.append((line[i:], i, len(line)))
            comment_line = True
            break
        if line.startswith("/*", i):
            start = i
            segment, i, depth = _block_scan(line, i + 2, 1, nested)
            comments.append(("/*" + segment, start, i))
            comment_line = True
            if depth:
                return comments, {"mode": "block",
                                  "depth": depth}, comment_line
            continue
        opened = _slash_string(kind, line, i)
        if opened is not None:
            i, state = opened[0], opened[1]
            if len(opened) > 2 and opened[2]:
                comments.extend(opened[2])
                comment_line = True
            if state is not None:
                return comments, state, comment_line
            continue
        if kind == "css" and line[i] in "\"'":
            i, state = _open_string(line, i, line[i], True)
            if state is not None:
                return comments, state, comment_line
            continue
        i += 1
    if context_free and not comments and not comment_line \
            and re.match(r"\s*\*(?:\s|/|$)", line):
        # A block-comment continuation line whose opener is not
        # in the scanned text (a context-free diff hunk). Full
        # files know no block is open, so the fallback stays
        # off there: a multiplication continuation is code.
        start = len(line) - len(line.lstrip())
        comments.append((line.strip(), start, len(line)))
        comment_line = True
    return comments, None, comment_line


def _html_comment_end(line, i):
    # Index just past the closing marker at or after i, or
    # None. --!> is the abrupt closing form.
    ends = [pos + len(marker)
            for marker in ("-->", "--!>")
            for pos in [line.find(marker, i)] if pos != -1]
    return min(ends) if ends else None


_HTML_RCDATA = {"textarea", "title"}
_HTML_RAWTEXT = {"script", "style", "xmp", "iframe",
                 "noembed", "noframes"}


def _scan_html(line, state, kind="html"):
    # XML and SVG read CDATA sections and processing
    # instructions as literal text. HTML reads textarea and
    # title content as RCDATA and script/style content as
    # raw text: a comment marker there is text, and only
    # the matching end tag closes the section. Inside SVG
    # or MathML foreign content in HTML, CDATA is literal
    # again and title/script are ordinary elements.
    comments = []
    i = 0
    comment_line = False
    foreign = state.get("foreign", 0) if state else 0
    if state and state.get("mode") == "html":
        end = _html_comment_end(line, 0)
        if end is None:
            return [(line.strip(), 0, len(line))], state, True
        comments.append((line[:end].strip(), 0, end))
        comment_line = True
        i = end
        state = None
    if state and state.get("mode") == "bogus":
        end = line.find(">")
        if end == -1:
            return comments, state, comment_line
        i = end + 1
        state = None
    if state and state.get("mode") in ("cdata", "pi"):
        marker = "]]>" if state["mode"] == "cdata" else "?>"
        end = line.find(marker)
        if end == -1:
            return comments, state, comment_line
        i = end + len(marker)
        state = None
    if state and state.get("mode") in ("rcdata", "rawtext"):
        name = state.get("name")
        if not name:
            return comments, state, comment_line
        match = re.search(
            r"</" + re.escape(name) + r"(?=[\s/>]|$)",
            line, re.I)
        if not match:
            return comments, state, comment_line
        i = match.start()
        state = None
    in_tag = bool(state and state.get("mode") == "tag")
    quote = state.get("quote") if in_tag else None
    tag_name = state.get("name") if in_tag else None
    tag_closing = state.get("closing") if in_tag else False
    tag_slash = state.get("slash", False) if in_tag else False
    while i < len(line):
        if in_tag:
            if quote:
                if line[i] == quote:
                    quote = None
            elif line[i] in "\"'":
                quote = line[i]
                tag_slash = False
            elif line[i] == ">":
                in_tag = False
                i += 1
                if kind == "html" and tag_name in (
                        "svg", "math"):
                    if tag_closing:
                        foreign = max(0, foreign - 1)
                    elif not tag_slash:
                        foreign += 1
                if kind == "html" and not foreign \
                        and not tag_closing and tag_name in (
                            _HTML_RCDATA | _HTML_RAWTEXT
                            | {"plaintext"}):
                    mode = ("rcdata" if tag_name in _HTML_RCDATA
                            else "rawtext")
                    name = None if tag_name == "plaintext" \
                        else tag_name
                    if name:
                        match = re.search(
                            r"</" + re.escape(name)
                            + r"(?=[\s/>]|$)", line[i:], re.I)
                        if not match:
                            return comments, {
                                "mode": mode, "name": name,
                                "foreign": foreign}, \
                                comment_line
                        i += match.start()
                    else:
                        return comments, {
                            "mode": mode, "name": None,
                            "foreign": foreign}, comment_line
                tag_name = None
                continue
            elif line[i] not in " \t\r":
                tag_slash = line[i] == "/"
            i += 1
            continue
        if line.startswith("<!--", i):
            comment_line = True
            if line.startswith(("<!-->", "<!--->"), i):
                # Abruptly closed empty comment.
                width = 5 if line.startswith("<!-->", i) else 6
                comments.append((line[i:i + width], i,
                                 i + width))
                i += width
                continue
            end = _html_comment_end(line, i + 4)
            if end is None:
                comments.append((line[i:], i, len(line)))
                return comments, {"mode": "html",
                                  "foreign": foreign}, \
                    comment_line
            comments.append((line[i:end], i, end))
            i = end
            continue
        if line.startswith("<![CDATA[", i) and (
                kind == "xml" or foreign):
            end = line.find("]]>", i + 9)
            if end == -1:
                return comments, {"mode": "cdata",
                                  "foreign": foreign}, \
                    comment_line
            i = end + 3
            continue
        if kind == "xml" and line.startswith("<?", i):
            end = line.find("?>", i + 2)
            if end == -1:
                return comments, {"mode": "pi",
                                  "foreign": foreign}, \
                    comment_line
            i = end + 2
            continue
        if kind == "html" and (
                line.startswith(("<?", "<!"), i)
                or (line.startswith("</", i)
                    and not re.match(r"</[A-Za-z]", line[i:]))):
            # A bogus comment ends at the first >.
            end = line.find(">", i)
            if end == -1:
                return comments, {"mode": "bogus",
                                  "foreign": foreign}, \
                    comment_line
            i = end + 1
            continue
        match = re.match(r"<(/?)([A-Za-z][\w:-]*)", line[i:])
        if match:
            in_tag = True
            quote = None
            tag_closing = bool(match.group(1))
            tag_name = match.group(2).lower()
            tag_slash = False
            i += match.end()
            continue
        if line.startswith("<!", i):
            in_tag = True
            quote = None
            tag_closing = False
            tag_name = None
            tag_slash = False
            i += 2
            continue
        i += 1
    if in_tag:
        return comments, {"mode": "tag", "quote": quote,
                          "name": tag_name,
                          "closing": tag_closing,
                          "slash": tag_slash,
                          "foreign": foreign}, comment_line
    if foreign:
        return comments, {"mode": "html-text",
                          "foreign": foreign}, comment_line
    return comments, None, comment_line


_PY_STRING = re.compile(r"(?i)([rubf]{0,2})('''|\"\"\"|'|\")")


def _scan_python(line, state):
    if state and state.get("mode") == "string":
        end = _string_end(line, 0, state["terminator"],
                          state["escape"])
        if end is None:
            return [], state, False
        return _scan_python_from(line, end)
    return _scan_python_from(line, 0)


def _scan_python_from(line, i):
    while i < len(line):
        if line[i] == "#":
            return [(line[i:], i, len(line))], None, True
        match = _PY_STRING.match(line, i)
        if match and not _ident_before(line, i,
                                       _PYTHON_KEYWORDS):
            prefix, terminator = match.group(1), match.group(2)
            escape = "r" not in prefix.lower()
            multiline = len(terminator) == 3
            end, state = _open_string(
                line, i + len(prefix), terminator, escape,
                multiline=multiline)
            if state is not None:
                return [], state, False
            i = end
            continue
        i += 1
    return [], None, False


def _scan_toml(line, state):
    if state and state.get("mode") == "string":
        end = _string_end(line, 0, state["terminator"],
                          state["escape"])
        if end is None:
            return [], state, False
        i = end
    else:
        i = 0
    while i < len(line):
        if line[i] == "#":
            return [(line[i:], i, len(line))], None, True
        if line.startswith(('"""', "'''"), i):
            terminator = line[i:i + 3]
            escape = terminator == '"""'
            end, new_state = _open_string(line, i, terminator,
                                          escape, multiline=True)
            if new_state is not None:
                return [], new_state, False
            i = end
            continue
        if line[i] in "\"'":
            end, new_state = _open_string(line, i, line[i],
                                          line[i] == '"')
            if new_state is not None:
                return [], new_state, False
            i = end
            continue
        i += 1
    return [], None, False


def _heredoc_body(line, state):
    # A queued heredoc body line, or None when state holds no
    # queue. Queue entries are (delimiter, strip): strip is
    # "tabs" for shell <<-, "indent" where the host syntax
    # strips leading whitespace (Ruby <<-/<<~, make recipes),
    # "make-continuation" for a backslash-joined make recipe,
    # or None for an exact terminator line. The resume state
    # takes over when the queue empties.
    if not state or state.get("mode") != "heredoc":
        return None
    queue = state["queue"]
    delimiter, strip = queue[0]
    if strip == "tabs":
        text = line.lstrip("\t")
    elif strip in ("indent", "make-continuation"):
        text = line.lstrip(" \t")
    else:
        text = line
    text = text.rstrip("\r")
    if strip == "make-continuation" and text.endswith("\\"):
        text = text[:-1].rstrip()
    if text == delimiter:
        queue = queue[1:]
        if queue:
            return [], {**state, "queue": queue}, False
        return [], state.get("resume"), False
    return [], state, False


def _queue_state(queue, resume=None):
    if not queue:
        return resume
    return {"mode": "heredoc", "queue": queue, "resume": resume}


def _shell_heredoc_at(line, i):
    # A shell heredoc opener at i as (delimiter, strip, end),
    # or None. The delimiter is one shell word with quotes
    # removed: quoted and escaped parts concatenate, and an
    # unquoted part runs to whitespace or a metacharacter, so
    # <<EOF#x, <<123, and <<'E'OF name their terminators.
    # $name, ${name}, $(...), and `...` stay literal in the
    # delimiter; $'...' and $"..." are quoting and unwrap.
    j = i + 2
    strip = None
    if j < len(line) and line[j] == "-":
        strip = "tabs"
        j += 1
    while j < len(line) and line[j] in " \t":
        j += 1
    parts = []
    while j < len(line):
        char = line[j]
        if char in " \t;|&()<>":
            break
        if char == "'":
            end = line.find("'", j + 1)
            if end == -1:
                return None
            parts.append(line[j + 1:end])
            j = end + 1
            continue
        if char == '"' or line.startswith('$"', j):
            start = j + 2 if char == "$" else j + 1
            buf = []
            k = start
            while k < len(line) and line[k] != '"':
                if line[k] == "\\" and k + 1 < len(line) \
                        and line[k + 1] in '$`"\\':
                    buf.append(line[k + 1])
                    k += 2
                else:
                    buf.append(line[k])
                    k += 1
            if k >= len(line):
                return None
            parts.append("".join(buf))
            j = k + 1
            continue
        if line.startswith("$'", j):
            end = _string_end(line, j + 2, "'", True)
            if end is None:
                return None
            parts.append(line[j + 2:end - 1])
            j = end
            continue
        if line.startswith(("$(", "${"), j):
            opener = line[j + 1]
            closer = ")" if opener == "(" else "}"
            depth = 0
            k = j + 1
            while k < len(line):
                if line[k] == opener:
                    depth += 1
                elif line[k] == closer:
                    depth -= 1
                    if depth == 0:
                        break
                k += 1
            if k >= len(line):
                return None
            parts.append(line[j:k + 1])
            j = k + 1
            continue
        if char == "`":
            end = line.find("`", j + 1)
            if end == -1:
                return None
            parts.append(line[j:end + 1])
            j = end + 1
            continue
        if char == "\\":
            if j + 1 >= len(line):
                return None
            parts.append(line[j + 1])
            j += 2
            continue
        start = j
        while j < len(line) and line[j] not in " \t;|&()<>\\'\"`":
            if line.startswith(("$(", "${", "$'", '$"'), j):
                break
            j += 1
        parts.append(line[start:j])
    if not parts:
        return None
    return "".join(parts), strip, j


_SHELL_DECLARE = {"declare", "local", "typeset", "export",
                  "readonly"}
_SHELL_RESET = {"then", "do", "else", "elif", "while",
                "until", "if", "time"}
_SHELL_IDENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")


def _scan_shell(kind, line, state):
    fish = kind == "shell-fish"
    body = _heredoc_body(line, state)
    if body is not None:
        return body
    i = 0
    pending = []
    arith = cond = old = bracket = 0
    # Expansion frames open across lines: "param" for ${ },
    # where a << is expansion text and queues no heredoc;
    # "cmd" for $( ), <( ), >( ), and subshell parentheses,
    # and "backtick" for `...`, where the text is shell
    # again and a heredoc queues. "subscript" is an
    # assignment or compound-element subscript and
    # "compound" a compound assignment value; a << in a
    # subscript is a shift or literal key and queues no
    # heredoc. The second frame element counts nesting;
    # the third saves the word context around the frame.
    # Assignment-shaped words count only where the shell
    # reads assignments: at a command start, or as a
    # declare-family argument for the compound form.
    frames = []
    tail = ""
    assign_ok = True
    declare_ok = False
    in_word = False
    word_role = None
    subscript_pending = False
    compound_pending = False
    redirect_pending = False
    redirect_restore = (True, False)

    def context():
        return (assign_ok, declare_ok, in_word, word_role,
                subscript_pending, compound_pending,
                redirect_pending, redirect_restore)

    def restore_context(saved):
        nonlocal assign_ok, declare_ok, in_word, word_role
        nonlocal subscript_pending, compound_pending
        nonlocal redirect_pending, redirect_restore
        (assign_ok, declare_ok, in_word, word_role,
         subscript_pending, compound_pending,
         redirect_pending, redirect_restore) = saved

    def top():
        return frames[-1][0] if frames else None

    def command_context():
        return top() in (None, "cmd", "backtick")

    def word_end():
        nonlocal assign_ok, declare_ok, in_word, word_role
        nonlocal subscript_pending, compound_pending
        if not in_word:
            return
        if word_role == "assign":
            assign_ok, declare_ok = True, False
        elif word_role in ("declare", "declare-arg"):
            assign_ok, declare_ok = False, True
        elif word_role == "reset":
            assign_ok, declare_ok = True, False
        elif word_role == "redirect":
            assign_ok, declare_ok = redirect_restore
        elif word_role == "element":
            pass
        else:
            assign_ok, declare_ok = False, False
        in_word = False
        word_role = None
        subscript_pending = False
        compound_pending = False

    def word_start(pos):
        nonlocal in_word, word_role
        nonlocal subscript_pending, compound_pending
        nonlocal redirect_pending
        if in_word or fish:
            return
        if not (command_context() or top() == "compound"):
            return
        in_word = True
        if redirect_pending:
            word_role = "redirect"
            redirect_pending = False
            return
        if top() == "compound":
            word_role = "element"
            return
        match = _SHELL_IDENT.match(line, pos)
        if not match:
            word_role = "declare-arg" if declare_ok else "other"
            return
        word = match.group(0)
        rest = line[match.end():]
        if assign_ok and rest.startswith("["):
            word_role = "assign"
            subscript_pending = True
        elif (assign_ok or declare_ok) and re.match(
                r"\+?=\(", rest):
            word_role = "assign" if assign_ok else "declare-arg"
            compound_pending = True
        elif assign_ok and re.match(r"\+?=", rest):
            word_role = "assign"
        elif declare_ok and re.match(r"\+?=", rest):
            word_role = "declare-arg"
        elif assign_ok and word in _SHELL_DECLARE and (
                not rest or rest[0] in " \t;|&()<>"):
            word_role = "declare"
        elif assign_ok and word in _SHELL_RESET and (
                not rest or rest[0] in " \t;|&()<>"):
            word_role = "reset"
        elif declare_ok:
            word_role = "declare-arg"
        else:
            word_role = "other"

    if state and state.get("mode") in ("shell-depth",
                                       "shell-cont"):
        arith, cond, old, bracket = state.get(
            "depths", (state.get("arith", 0),
                       state.get("cond", 0),
                       state.get("old", 0),
                       state.get("bracket", 0)))
        pending = list(state.get("queue", []))
        frames = [list(frame)
                  for frame in state.get("frames", [])]
        tail = state.get("tail", "")
        if state.get("context"):
            restore_context(state["context"])
    if state and state.get("mode") == "string":
        # A quote opened on the heredoc line carries the
        # queue, the operator depth, and the expansion
        # frames across the string; all resume where the
        # string closes.
        end = _string_end(line, 0, state["terminator"],
                          state["escape"])
        if end is None:
            return [], state, False
        i = end
        pending = list(state.get("queue", []))
        arith, cond, old, bracket = state.get(
            "depths", (0, 0, 0, 0))
        frames = [list(frame)
                  for frame in state.get("frames", [])]
        if state.get("context"):
            restore_context(state["context"])
        in_word = True
    if tail:
        # The previous physical line ended inside a token
        # the continuation joins to this line (an opener, a
        # delimiter, ${, [[, ((, ...). Scan the joined text;
        # comment spans shift back by the tail length.
        line = tail + line
    offset = len(tail)
    stripped = line.rstrip("\r")
    backslashes = len(stripped) - len(stripped.rstrip("\\"))
    continuation = backslashes % 2 == 1

    def deferred(queue=True, carry_context=False):
        # State for a logical line that is still open: a
        # continuation, an operator depth, or an expansion
        # frame. A queued heredoc body starts after it ends.
        # The word context carries only while the logical
        # line is open; a fresh line is a fresh command.
        new_state = {"mode": "shell-cont"}
        if queue and pending:
            new_state["queue"] = pending
        if arith or cond or old:
            new_state["depths"] = (arith, cond, old, bracket)
        if frames:
            new_state["frames"] = frames
        if carry_context or frames or arith or cond or old:
            new_state["context"] = context()
        if len(new_state) == 1:
            return None
        return new_state

    def end_state():
        # The state at a physical line end. The body of a
        # queued heredoc starts here unless the logical line
        # is still open: a continuation, an operator depth,
        # or a parameter expansion the opener precedes. A
        # command substitution frame does not defer the
        # body; it resumes after the terminator.
        if continuation or arith or cond or old or (
                frames and frames[-1][0] == "param"):
            return deferred(carry_context=True)
        if pending:
            return _queue_state(pending, deferred(queue=False))
        return deferred()

    def string_state(new_state):
        if pending:
            new_state = {**new_state, "queue": pending}
        if arith or cond or old:
            new_state = {**new_state,
                         "depths": (arith, cond, old, bracket)}
        if frames:
            new_state = {**new_state, "frames": frames}
        return {**new_state, "context": context()}

    def comment_state():
        if pending:
            return _queue_state(pending, deferred(queue=False))
        return deferred()

    def open_string(at, terminator, escape):
        end, new_state = _open_string(line, at, terminator,
                                      escape, multiline=True)
        if new_state is not None:
            return None, string_state(new_state)
        return end, None

    while i < len(line):
        char = line[i]
        if arith:
            # Inside (( )) / $(( )) a << is a shift, not a
            # heredoc; a closed (( earlier on the line does
            # not disable a later heredoc.
            if char == "(":
                arith += 1
            elif char == ")":
                arith -= 1
                if not arith:
                    in_word = True
            i += 1
            continue
        if continuation and i == len(stripped) - 2 \
                and char in "<$[(" and not (cond or old) \
                and not (frames and frames[-1][0] == "param"
                         and char != "$"):
            # A token split by the continuation: the next
            # line joins to this character before either is
            # read (<<, <<<, ${, $(, [[, ((, <().
            new_state = deferred(carry_context=True) or \
                {"mode": "shell-cont", "context": context()}
            new_state["tail"] = char
            return [], new_state, False
        if not fish and line.startswith("$((", i):
            word_start(i)
            arith = 2
            i += 3
            continue
        if frames and frames[-1][0] == "param":
            # Inside ${ } a <<, a #, and a bare (( are
            # expansion text. A nested ${ } stays text; a
            # nested $( ) or `...` is shell again.
            if line.startswith("${", i):
                frames.append(["param", 0, context()])
                i += 2
                continue
            if line.startswith(("$(", "<(", ">("), i):
                frames.append(["cmd", 1, context()])
                assign_ok, declare_ok = True, False
                in_word = False
                word_role = None
                redirect_pending = False
                i += 2
                continue
            if char == "}":
                saved = frames.pop()
                if len(saved) > 2:
                    restore_context(saved[2])
                in_word = True
                i += 1
                continue
            if char == "`":
                frames.append(["backtick", 0, context()])
                assign_ok, declare_ok = True, False
                in_word = False
                word_role = None
                redirect_pending = False
                i += 1
                continue
            if line.startswith("$'", i):
                end, new_state = open_string(i + 1, "'", True)
                if new_state is not None:
                    return [], new_state, False
                i = end
                continue
            if char == "'":
                end, new_state = open_string(i, "'", False)
                if new_state is not None:
                    return [], new_state, False
                i = end
                continue
            if char == '"':
                end, new_state = open_string(i, '"', True)
                if new_state is not None:
                    return [], new_state, False
                i = end
                continue
            if char == "\\":
                i += 2
                continue
            i += 1
            continue
        if not fish and line.startswith("((", i):
            word_start(i)
            arith = 2
            i += 2
            continue
        if char == "#" and top() != "subscript" and (
                i == 0 or line[i - 1] in " \t;|&()<>"):
            start = max(i - offset, 0)
            return [(line[i:], start, len(line) - offset)], \
                comment_state(), True
        if line.startswith("<<<", i):
            # A here-string is one operator: consuming only
            # part of it leaves << to queue a heredoc that
            # hides every following comment. Its word is a
            # redirection target.
            word_end()
            redirect_restore = (assign_ok, declare_ok)
            redirect_pending = True
            assign_ok = declare_ok = False
            i += 3
            continue
        if not fish and not (cond or old) \
                and top() != "subscript" \
                and line.startswith("<<", i):
            opener = _shell_heredoc_at(line, i)
            if opener is not None:
                word_end()
                saved = (assign_ok, declare_ok)
                delimiter, strip, i = opener
                pending.append((delimiter, strip))
                assign_ok, declare_ok = saved
                continue
            if len(stripped) - i > 4096:
                # A split opener sits at the line end; a
                # fragment this long is not one, and slicing
                # it per << is quadratic.
                i += 2
                continue
            fragment = stripped[i:]
            if continuation and fragment.endswith("\\"):
                # The opener or its delimiter is split by
                # the continuation; join before reading it.
                new_state = deferred(carry_context=True) or \
                    {"mode": "shell-cont",
                     "context": context()}
                new_state["tail"] = fragment[:-1]
                return [], new_state, False
            if fragment.count("'") % 2 or \
                    fragment.count('"') % 2 or \
                    fragment.count("`") % 2 or \
                    "${" in fragment or "$(" in fragment:
                # A quoted or expansion delimiter word spans
                # the line; join with the newline in it.
                new_state = deferred(carry_context=True) or \
                    {"mode": "shell-cont",
                     "context": context()}
                new_state["tail"] = fragment + "\n"
                return [], new_state, False
            i += 2
            continue
        if line.startswith("[[", i) and (
                i == 0 or line[i - 1] in " \t;|&(!") and (
                i + 2 >= len(line) or line[i + 2] in " \t"):
            word_end()
            cond += 1
            i += 2
            continue
        if cond and line.startswith("]]", i):
            cond -= 1
            if not cond:
                in_word = True
                word_role = "other"
            i += 2
            continue
        if line.startswith("$[", i) and top() != "subscript":
            word_start(i)
            old += 1
            i += 2
            continue
        if old and char == "[":
            bracket += 1
            i += 1
            continue
        if old and char == "]":
            if bracket:
                bracket -= 1
            else:
                old -= 1
                if not old:
                    in_word = True
            i += 1
            continue
        if not fish and line.startswith("${", i):
            word_start(i)
            frames.append(["param", 0, context()])
            i += 2
            continue
        if line.startswith(("$(", "<(", ">("), i):
            word_start(i)
            frames.append(["cmd", 1, context()])
            assign_ok, declare_ok = True, False
            in_word = False
            word_role = None
            redirect_pending = False
            i += 2
            continue
        if char == "`" and not fish:
            if frames and frames[-1][0] == "backtick":
                saved = frames.pop()
                if len(saved) > 2:
                    restore_context(saved[2])
                in_word = True
            else:
                word_start(i)
                frames.append(["backtick", 0, context()])
                assign_ok, declare_ok = True, False
                in_word = False
                word_role = None
                redirect_pending = False
            i += 1
            continue
        if char == "(" and compound_pending:
            frames.append(["compound", 0, context()])
            compound_pending = False
            in_word = False
            word_role = None
            i += 1
            continue
        if char == "(":
            if frames and frames[-1][0] == "cmd":
                frames[-1][1] += 1
                word_end()
                assign_ok, declare_ok = True, False
            elif top() in ("compound", "subscript"):
                word_start(i)
            else:
                word_end()
                frames.append(["cmd", 1, context()])
                assign_ok, declare_ok = True, False
                in_word = False
                word_role = None
                redirect_pending = False
            i += 1
            continue
        if char == ")" and top() == "compound":
            saved = frames.pop()
            restore_context(saved[2])
            in_word = True
            i += 1
            continue
        if char == ")":
            if frames and frames[-1][0] == "cmd":
                frames[-1][1] -= 1
                if not frames[-1][1]:
                    saved = frames.pop()
                    if len(saved) > 2:
                        restore_context(saved[2])
                    in_word = True
                else:
                    in_word = True
                    word_role = "other"
            elif command_context():
                word_end()
                assign_ok, declare_ok = True, False
                redirect_pending = False
            i += 1
            continue
        if char == "[" and top() == "subscript":
            frames[-1][1] += 1
            i += 1
            continue
        if char == "]" and top() == "subscript":
            frames[-1][1] -= 1
            if not frames[-1][1]:
                saved = frames.pop()
                restore_context(saved[2])
                in_word = True
            i += 1
            continue
        if char == "[" and subscript_pending:
            frames.append(["subscript", 1, context()])
            subscript_pending = False
            i += 1
            continue
        if char == "[" and top() == "compound" and not in_word:
            # An element-leading bracket is a subscript or a
            # literal bracket word; << inside it queues no
            # heredoc and # is not a comment marker there.
            word_start(i)
            frames.append(["subscript", 1, context()])
            i += 1
            continue
        if line.startswith("$'", i) and not fish:
            word_start(i)
            end, new_state = open_string(i + 1, "'", True)
            if new_state is not None:
                return [], new_state, False
            i = end
            continue
        if char == "'":
            # Shell single quotes have no escapes (fish allows
            # \' and \\); both may span lines.
            word_start(i)
            end, new_state = open_string(
                i, "'", True if fish else False)
            if new_state is not None:
                return [], new_state, False
            i = end
            continue
        if char == '"':
            word_start(i)
            end, new_state = open_string(i, '"', True)
            if new_state is not None:
                return [], new_state, False
            i = end
            continue
        if char == "\\":
            # An escaped character is word text; a trailing
            # backslash continues the logical line and keeps
            # the context for the next line.
            if line[i + 1:].strip("\r"):
                word_start(i)
            i += 2
            continue
        if char in " \t\r":
            if command_context() or top() == "compound":
                word_end()
            i += 1
            continue
        if command_context() and not cond and not old \
                and not fish and char in "<>":
            # A redirection target is a filename word, not
            # an assignment; the context before the operator
            # resumes after the target.
            word_end()
            redirect_restore = (assign_ok, declare_ok)
            redirect_pending = True
            assign_ok = declare_ok = False
            i += 1
            if i < len(line) and line[i] in ">&|":
                i += 1
            continue
        if command_context() and char in ";|&":
            word_end()
            assign_ok, declare_ok = True, False
            redirect_pending = False
            i += 1
            continue
        if command_context() and char in "{}" and (
                i + 1 >= len(line)
                or line[i + 1] in " \t;|&()<>"):
            word_end()
            assign_ok = char == "{"
            declare_ok = False
            redirect_pending = False
            i += 1
            continue
        if command_context() and char == "!" and (
                i + 1 >= len(line)
                or line[i + 1] in " \t"):
            word_end()
            assign_ok, declare_ok = True, False
            i += 1
            continue
        word_start(i)
        i += 1
    return [], end_state(), False


def _shell_embedded(line, state, resume, done):
    # One line of shell embedded in a host syntax
    # (Dockerfile RUN/COPY, a spec shell section), with the
    # shell state carried across lines. Returns the host
    # state: the heredoc queue when a body starts, resume
    # carrying the open shell state while the logical line
    # continues, or done when the line is complete.
    # Comments on the line belong to the host syntax and
    # are not read here, except that a shell comment ends
    # the logical line, so a queued body starts after it.
    _comments, shell_state, _line = _scan_shell(
        "shell-sh", line, state)
    if shell_state is None:
        return done
    if shell_state.get("mode") == "heredoc":
        interrupted = shell_state.get("resume")
        after = done if interrupted is None else \
            {**resume, "shell_state": interrupted}
        return _queue_state(shell_state["queue"], after)
    return {**resume, "shell_state": shell_state}


# A block scalar header, with anchor and tag properties in
# either order between the marker and the indicator:
# "key: &a |", "key: !!str >-", "- &a |", "&a |".
_YAML_ANCHOR = r"&[^\s\[\]{},]+"
_YAML_TAG = r"!(?:<[^>\s]*>|[^\s\[\]{},]*)"
_YAML_PROPERTIES = (
    r"(?:(?:" + _YAML_ANCHOR + r"\s+" + _YAML_TAG
    + r"|" + _YAML_TAG + r"\s+" + _YAML_ANCHOR
    + r"|" + _YAML_ANCHOR + r"|" + _YAML_TAG + r")\s+)?")
_YAML_BLOCK_HEADER = re.compile(
    r"(?:^\s*|^---\s+|[:\-\?]\s+)" + _YAML_PROPERTIES
    + r"[|>](?:[+-][0-9]?|[0-9][+-]?)?\s*(?:#.*)?$")


def _yaml_scalar_start(line, i):
    # A quote opens a quoted scalar only where a scalar can
    # start: line start, after a mapping/sequence/flow marker,
    # or after an anchor/tag. Mid-plain-scalar ("don't",
    # 'say "hi') the quote is scalar text and a later # is
    # the comment.
    j = _skip_space_back(line, i)
    if j == 0:
        return True
    if line[j - 1] in ":[{,-?":
        return True
    # An anchor or tag token directly before the quote.
    k = j
    while k > 0 and j - k < 256 and not line[k - 1].isspace():
        k -= 1
    if line[k:k + 1] not in ("&", "!"):
        return False
    return k == 0 or line[_skip_space_back(line, k) - 1] in \
        ":[{,-?" if _skip_space_back(line, k) else True


def _scan_yaml(line, state):
    if state and state.get("mode") == "yaml-block":
        if not line.strip():
            return [], state, False
        indent = len(line) - len(line.lstrip(" "))
        if indent > state["indent"]:
            return [], state, False
        state = None
    resumed_string = bool(state
                          and state.get("mode") == "string")
    if resumed_string:
        end = _string_end(line, 0, state["terminator"],
                          state["escape"])
        if end is None:
            return [], state, False
        i = end
    else:
        i = 0
    # A block scalar header: the indented lines after it are
    # scalar content, not comments. A header shape inside a
    # quoted scalar or a comment is text, not a header.
    header = None if resumed_string else \
        _YAML_BLOCK_HEADER.search(line)
    comments = []
    quoted = []
    comment_start = None
    while i < len(line):
        char = line[i]
        if char == "#" and (i == 0 or line[i - 1] in " \t"):
            comments = [(line[i:], i, len(line))]
            comment_start = i
            break
        if char == "'" and _yaml_scalar_start(line, i):
            end, new_state = _open_string(line, i, "'", "double",
                                          multiline=True)
            if new_state is not None:
                return [], new_state, False
            quoted.append((i, end))
            i = end
            continue
        if char == '"' and _yaml_scalar_start(line, i):
            end, new_state = _open_string(line, i, '"', True,
                                          multiline=True)
            if new_state is not None:
                return [], new_state, False
            quoted.append((i, end))
            i = end
            continue
        i += 1
    if header and (
            (comment_start is not None
             and header.start() >= comment_start)
            or any(start <= header.start() < end
                   for start, end in quoted)):
        header = None
    if header:
        indent = len(line) - len(line.lstrip(" "))
        return comments, {"mode": "yaml-block",
                          "indent": indent}, bool(comments)
    return comments, None, bool(comments)


_RUBY_PERCENT = re.compile(
    r"%(?:([wWiIqQrsx])([^\w\s])|([([{<|!]))")
_RUBY_HEREDOC = re.compile(
    r"<<([-~])?(['\"`]?)([A-Za-z_][A-Za-z0-9_]*)\2")
_RUBY_VALUE_WORDS = {
    "return", "yield", "raise", "puts", "print", "p", "pp",
    "warn", "throw", "case", "when", "if", "unless", "while",
    "until", "and", "or", "not", "begin",
}


def _ruby_heredoc_at(line, i):
    # A Ruby heredoc opener at i as (delimiter, strip, end),
    # or None. << after a value appends or shifts (arr<<EOS,
    # arr<<"EOS", a << b), so an opener counts only in a
    # value position: after an operator or opening bracket,
    # at the line start, or after a common output, raise, or
    # return form. A method name outside those forms is
    # read as a value.
    match = _RUBY_HEREDOC.match(line, i)
    if not match:
        return None
    j = _skip_space_back(line, i)
    if j and line[j - 1] not in "=(,[{;:?+-*/%<>&|^!~":
        word = _word_before(line, j)
        if word not in _RUBY_VALUE_WORDS:
            return None
        # A receiver makes it a call on a value, not the
        # bare form: obj.puts <<EOS appends to the result
        # or passes a heredoc, and the scanner cannot tell.
        head = _skip_space_back(line, j - len(word))
        if head and line[head - 1] == ".":
            return None
    modifier, _quote, delimiter = match.groups()
    strip = "indent" if modifier else None
    return delimiter, strip, match.end()


def _ruby_percent_end(line, i, opener, closer, depth):
    # Scan a percent literal body from i. Paired delimiters
    # nest: %w[a[b] # text] ends at the second ]. Returns
    # (end, depth); end is None when the literal continues
    # past the line, with the nesting depth to resume.
    while i < len(line):
        if line[i] == "\\":
            i += 2
            continue
        if opener != closer and line[i] == opener:
            depth += 1
        elif line[i] == closer:
            depth -= 1
            if not depth:
                return i + 1, 0
        i += 1
    return None, depth


def _scan_ruby(line, state):
    body = _heredoc_body(line, state)
    if body is not None:
        return body
    if state and state.get("mode") == "ruby-end":
        return [], state, False
    if state and state.get("mode") == "ruby-block":
        if line.startswith("=end"):
            return [(line, 0, len(line))], None, True
        return [(line, 0, len(line))], state, True
    if line.rstrip() == "__END__":
        return [], {"mode": "ruby-end"}, False
    if line.startswith("=begin"):
        return [(line, 0, len(line))], \
            {"mode": "ruby-block"}, True
    i = 0
    pending = []
    if state and state.get("mode") == "string":
        end = _string_end(line, 0, state["terminator"],
                          state["escape"])
        if end is None:
            return [], state, False
        i = end
        pending = state.get("queue", [])
    if state and state.get("mode") == "percent":
        end, depth = _ruby_percent_end(
            line, 0, state["opener"], state["closer"],
            state["depth"])
        if end is None:
            return [], {**state, "depth": depth}, False
        i = end
        pending = state.get("queue", [])
        if state.get("letter") == "r":
            while i < len(line) and line[i].islower():
                i += 1
    while i < len(line):
        if line[i] == "#":
            return [(line[i:], i, len(line))], \
                _queue_state(pending), True
        if line.startswith("<<", i):
            opener = _ruby_heredoc_at(line, i)
            if opener is not None:
                delimiter, strip, i = opener
                pending.append((delimiter, strip))
                continue
        if line[i] == "/" and _regex_allowed(
                line, i, extra=("when", "elsif", "unless",
                                "until", "while", "if", "and",
                                "or", "not", "then", "begin",
                                "rescue", "puts", "print",
                                "raise")):
            end = _regex_end(line, i)
            if end is not None:
                i = end
                while i < len(line) and line[i].islower():
                    i += 1
                continue
        percent = _RUBY_PERCENT.match(line, i)
        if percent:
            letter = percent.group(1)
            opener = percent.group(2) or percent.group(3)
            pairs = {"(": ")", "[": "]", "{": "}", "<": ">"}
            closer = pairs.get(opener, opener)
            end, depth = _ruby_percent_end(
                line, i + percent.end(), opener, closer, 1)
            if end is None:
                new_state = {"mode": "percent",
                             "opener": opener,
                             "closer": closer, "depth": depth,
                             "letter": letter}
                if pending:
                    new_state["queue"] = pending
                return [], new_state, False
            i = end
            if letter == "r":
                while i < len(line) and line[i].islower():
                    i += 1
            continue
        if line[i] in "\"'":
            end, new_state = _open_string(line, i, line[i], True,
                                          multiline=True)
            if new_state is not None:
                if pending:
                    new_state = {**new_state, "queue": pending}
                return [], new_state, False
            i = end
            continue
        i += 1
    return [], _queue_state(pending), False


_PERL_HEREDOC = re.compile(
    r"<<([-~])?(?:(['\"])([A-Za-z_][A-Za-z0-9_]*)\2"
    r"|\\([A-Za-z_][A-Za-z0-9_]*)"
    r"|([A-Za-z_][A-Za-z0-9_]*))")
_PERL_VALUE_WORDS = {
    "print", "say", "return", "die", "warn", "my", "local",
    "our", "state", "given", "when", "if", "unless", "while",
    "until", "and", "or", "not", "split", "grep", "map",
}
_PERL_QUOTE_OP = re.compile(r"(qq|qw|qx|qr|q|m|s|tr|y)(?=[^A-Za-z0-9_\s])")
_PERL_PAIRS = {"(": ")", "[": "]", "{": "}", "<": ">"}


def _perl_heredoc_at(line, i):
    # A Perl heredoc opener at i as (delimiter, strip, end),
    # or None. After a value << shifts, so an opener counts
    # only in a value position: after an operator or opening
    # bracket, at the line start, or after a common keyword.
    match = _PERL_HEREDOC.match(line, i)
    if not match:
        return None
    j = _skip_space_back(line, i)
    if j and line[j - 1] not in "=(,[{;:?+-*/%<>&|^!~":
        if _word_before(line, j) not in _PERL_VALUE_WORDS:
            return None
    modifier = match.group(1)
    delimiter = match.group(3) or match.group(4) \
        or match.group(5)
    strip = "indent" if modifier else None
    return delimiter, strip, match.end()


def _perl_delimited(line, i):
    # End of a delimited section starting at the delimiter
    # character i (paired delimiters nest), or None.
    opener = line[i]
    closer = _PERL_PAIRS.get(opener, opener)
    depth = 0
    j = i + 1
    while j < len(line):
        if line[j] == "\\":
            j += 2
            continue
        if closer != opener and line[j] == opener:
            depth += 1
        elif line[j] == closer:
            if depth == 0:
                return j + 1
            depth -= 1
        j += 1
    return None


def _scan_perl(line, state):
    # Hash comments; single, double, and backtick strings;
    # q/qq/qw/qx/qr and m/s/tr/y delimited forms; regex
    # literals in value positions; heredoc bodies and POD
    # are literal text. $#name is the last-index operator,
    # not a comment.
    body = _heredoc_body(line, state)
    if body is not None:
        return body
    if state and state.get("mode") in ("perl-end",):
        return [], state, False
    if state and state.get("mode") == "perl-pod":
        if line.startswith("=cut"):
            return [], None, False
        return [], state, False
    if line.rstrip() in ("__END__", "__DATA__"):
        return [], {"mode": "perl-end"}, False
    if re.match(r"=[A-Za-z]", line):
        return [], {"mode": "perl-pod"}, False
    i = 0
    pending = []
    if state and state.get("mode") == "string":
        end = _string_end(line, 0, state["terminator"],
                          state["escape"])
        if end is None:
            return [], state, False
        i = end
        pending = state.get("queue", [])
    while i < len(line):
        if line[i] == "#":
            if i > 0 and line[i - 1] == "$" and i + 1 < len(line) \
                    and (line[i + 1].isalpha()
                         or line[i + 1] in "_{"):
                i += 1
                continue
            return [(line[i:], i, len(line))], \
                _queue_state(pending), True
        if line.startswith("<<", i):
            opener = _perl_heredoc_at(line, i)
            if opener is not None:
                delimiter, strip, i = opener
                pending.append((delimiter, strip))
                continue
        if line[i] in "\"'`":
            end, new_state = _open_string(
                line, i, line[i], True, multiline=True)
            if new_state is not None:
                if pending:
                    new_state = {**new_state, "queue": pending}
                return [], new_state, False
            i = end
            continue
        quote = _PERL_QUOTE_OP.match(line, i)
        if quote and not _ident_char_before(line, i) and not (
                i >= 2 and line[i - 2:i] in ("->", "::")):
            # A quote operator in a value position: after an
            # operator, bracket, or keyword, not after a
            # value (a sub or method named q, a hash key).
            j = _skip_space_back(line, i)
            if j == 0 or line[j - 1] in "=(,[{;:?+-*/%<>&|^!~" \
                    or _word_before(line, j) in \
                    _PERL_VALUE_WORDS:
                end = _perl_delimited(line, quote.end())
                if end is not None:
                    if quote.group(1) in ("s", "tr", "y"):
                        # The replacement section follows,
                        # with its own delimiter when the
                        # first section was paired.
                        k = end
                        if line[quote.end()] in _PERL_PAIRS:
                            if k < len(line) and line[k] in \
                                    _PERL_PAIRS:
                                second = _perl_delimited(
                                    line, k)
                                if second is not None:
                                    end = second
                        else:
                            second = _perl_delimited(
                                line, end - 1)
                            if second is not None:
                                end = second
                    i = end
                    while i < len(line) and line[i].isalpha():
                        i += 1
                    continue
        if line[i] == "/" and _regex_allowed(
                line, i, extra=tuple(_PERL_VALUE_WORDS)):
            end = _regex_end(line, i)
            if end is not None:
                i = end
                while i < len(line) and line[i].isalpha():
                    i += 1
                continue
        i += 1
    return [], _queue_state(pending), False


def _scan_awk(line, state):
    i = 0
    if state and state.get("mode") == "string":
        end = _string_end(line, 0, state["terminator"],
                          state["escape"])
        if end is None:
            return [], state, False
        i = end
    while i < len(line):
        if line[i] == "#":
            return [(line[i:], i, len(line))], None, True
        if line[i] == '"':
            end, new_state = _open_string(line, i, '"', True)
            if new_state is not None:
                return [], new_state, False
            i = end
            continue
        if line[i] == "/" and _regex_allowed(
                line, i, extra=("print", "printf", "return",
                                "getline")):
            end = _regex_end(line, i)
            if end is not None:
                i = end
                continue
        i += 1
    return [], None, False


def _scan_continuation(line, state, markers):
    # Full-line comments with backslash continuation: a
    # comment line inside a continuation is a comment and
    # the continuation persists past it (the value line
    # after it still joins); a comment line itself does not
    # continue. An even run of trailing backslashes is an
    # escaped backslash, not a continuation.
    stripped = line.rstrip("\r")
    backslashes = len(stripped) - len(stripped.rstrip("\\"))
    continues = backslashes % 2 == 1
    comment, _state, comment_line = _scan_full_line(
        line, markers)
    if comment_line:
        return comment, state, True
    if not line.strip():
        return [], None, False
    if continues:
        return [], {"mode": "continuation"}, False
    return [], None, False


def _scan_full_line(line, markers, leading_space=True):
    stripped = line.lstrip(" \t") if leading_space else line
    if stripped[:1] in markers:
        return [(stripped, len(line) - len(stripped),
                 len(line))], None, True
    return [], None, False


def _scan_docker(line, state):
    # RUN and COPY heredocs carry literal bodies; the exec
    # form (a JSON array) runs no shell and queues nothing.
    # A backslash continuation keeps the instruction open,
    # and the shell state (a parameter expansion, a split
    # opener, a queued heredoc) carries across its lines.
    body = _heredoc_body(line, state)
    if body is not None:
        return body
    instruction = state.get("instruction") \
        if state and state.get("mode") == "docker" else None
    shell_state = state.get("shell_state") \
        if state and state.get("mode") == "docker" else None
    stripped = line.lstrip(" \t")
    if stripped.startswith("#"):
        # A comment line ends a joined logical line, so a
        # heredoc queued on it starts its body after the
        # comment; an open expansion carries past it.
        if shell_state and shell_state.get("queue") and \
                shell_state.get("mode") == "shell-cont":
            resume = {"mode": "docker",
                      "instruction": instruction}
            frames = {key: value for key, value
                      in shell_state.items() if key != "queue"}
            if len(frames) > 1:
                resume["shell_state"] = frames
            return [(stripped, len(line) - len(stripped),
                     len(line))], _queue_state(
                         shell_state["queue"], resume), True
        return [(stripped, len(line) - len(stripped),
                 len(line))], state, True
    rest = line
    if instruction is None:
        match = re.match(r"[ \t]*(RUN|COPY)\b(.*)$", line, re.I)
        if match:
            instruction = match.group(1).upper()
            rest = match.group(2)
            tokens = rest.strip()
            while tokens.startswith("--"):
                parts = tokens.split(None, 1)
                tokens = parts[1] if len(parts) > 1 else ""
            if tokens.startswith("["):
                instruction = None
    if not instruction:
        return [], None, False
    resume = {"mode": "docker", "instruction": instruction}
    new_state = _shell_embedded(rest, shell_state, resume,
                                None)
    if new_state is None:
        # The instruction is complete unless its line
        # continues it.
        if line.rstrip().endswith("\\") and \
                (len(line.rstrip())
                 - len(line.rstrip().rstrip("\\"))) % 2 == 1:
            return [], resume, False
        return [], None, False
    return [], new_state, False


_SPEC_SHELL_SECTIONS = {
    "prep", "build", "install", "check", "clean", "pre",
    "post", "preun", "postun", "pretrans", "posttrans",
    "triggerin", "triggerun", "triggerprein", "triggerpostun",
    "filetriggerin", "filetriggerun", "filetriggerprein",
    "filetriggerpostun", "transfiletriggerin",
    "transfiletriggerun", "transfiletriggerprein",
    "transfiletriggerpostun", "verifyscript",
    "generate_buildrequires",
}
_SPEC_TEXT_SECTIONS = {
    "description", "files", "changelog", "package",
    "patchlist", "sourcelist",
}


def _scan_spec(line, state):
    # Shell sections queue heredocs like shell; text sections
    # and the preamble do not, so a <<EOF mention there hides
    # no comment. Comments are full-line only. The shell
    # state carries across the section's lines, so a
    # parameter expansion, a split opener, and a queued
    # heredoc on a continued line read as shell.
    resume = {"mode": "spec",
              "shell": bool(state and state.get("shell"))}
    shell_state = state.get("shell_state") \
        if state and state.get("mode") == "spec" else None
    body = _heredoc_body(line, state)
    if body is not None:
        return body
    stripped = line.lstrip(" \t")
    if stripped.startswith("#"):
        comment = [(stripped, len(line) - len(stripped),
                    len(line))]
        if shell_state and shell_state.get("queue") and \
                shell_state.get("mode") == "shell-cont":
            # The comment ends the joined logical line, so
            # the queued body starts after it.
            frames = {key: value for key, value
                      in shell_state.items() if key != "queue"}
            after = resume
            if len(frames) > 1:
                after = {**resume, "shell_state": frames}
            return comment, _queue_state(
                shell_state["queue"], after), True
        if shell_state:
            resume = {**resume, "shell_state": shell_state}
        return comment, resume, True
    match = re.match(r"%([A-Za-z_]+)\b", line)
    if match and shell_state is None:
        section = match.group(1).lower()
        if section in _SPEC_SHELL_SECTIONS:
            resume["shell"] = True
        elif section in _SPEC_TEXT_SECTIONS:
            resume["shell"] = False
    if resume["shell"]:
        return [], _shell_embedded(line, shell_state, resume,
                                   resume), False
    return [], resume, False


def _make_ref_step(line, i, stack):
    # One step of make reference tracking at i: $( and ${
    # open a reference, plain parentheses nest inside a
    # $( ), plain braces inside a ${ }, and $$ is an escaped
    # dollar. Returns (next_index, stack); a # inside a
    # reference is literal text, not a comment.
    if line.startswith("$$", i):
        return i + 2, stack
    if line.startswith(("$(", "${"), i):
        return i + 2, stack + [")" if line[i + 1] == "("
                               else "}"]
    if stack:
        if line[i] == stack[-1]:
            return i + 1, stack[:-1]
        if line[i] in "({" and (
                (stack[-1] == ")" and line[i] == "(")
                or (stack[-1] == "}" and line[i] == "{")):
            return i + 1, stack + [stack[-1]]
    return i + 1, stack


def _blank_make_refs(line, stack=()):
    # The recipe line with make references blanked to
    # spaces, offsets preserved: make expands a reference
    # before the shell reads the recipe, so a # inside one
    # is not a shell comment. The stack carries a reference
    # split over a joined recipe line.
    chars = list(line)
    stack = list(stack)
    i = 0
    while i < len(line):
        start = i
        was_open = bool(stack)
        i, stack = _make_ref_step(line, i, stack)
        if was_open or stack:
            for j in range(start, i):
                chars[j] = " "
    return "".join(chars), stack


def _scan_make(line, state):
    # A recipe line goes to the shell; its comment rules are
    # the shell's. A recipe heredoc body is literal only
    # where make joins the recipe into one shell invocation:
    # .ONESHELL, or a backslash-joined logical line. A plain
    # recipe queues nothing. Outside recipes # is a comment
    # unless escaped or inside a $( ) / ${ } reference, where
    # it is literal text; a define body is literal text.
    oneshell = bool(state and state.get("oneshell"))
    resume = {"mode": "make", "oneshell": oneshell}
    ref_stack = list(state.get("ref_stack", [])) \
        if state and state.get("mode") == "make" else []
    body = _heredoc_body(line, state)
    if body is not None:
        return body
    if state and state.get("mode") == "make" \
            and state.get("define"):
        if re.match(r"endef\b", line):
            return [], resume, False
        return [], {**resume, "define": True}, False
    if re.match(r"\.ONESHELL\s*:", line):
        oneshell = True
        resume["oneshell"] = True
    if re.match(r"(?:export\s+|override\s+)*define\s+\S",
                line):
        resume["define"] = True
    recipe = None
    if line.startswith("\t"):
        recipe = line[1:]
    else:
        match = re.match(r"[^#\t=][^:=]*:(?:[^;]*);(.*)$", line)
        if match:
            recipe = match.group(1)
    if recipe is not None:
        # The shell state carries where make joins the
        # recipe into one invocation: .ONESHELL, or a
        # backslash-joined logical line. A plain recipe
        # line starts a fresh shell, so its queue and its
        # open expansions drop at the line end.
        shell_state = state.get("shell_state") \
            if state and state.get("mode") == "make" else None
        blanked, ref_stack = _blank_make_refs(recipe, ref_stack)
        comments, shell_state, comment_line = _scan_shell(
            "shell-bash", blanked, shell_state)
        offset = len(line) - len(recipe)
        comments = [(recipe[start:end], start + offset,
                     end + offset)
                    for _text, start, end in comments]
        stripped = line.rstrip("\r")
        joined = (len(stripped)
                  - len(stripped.rstrip("\\"))) % 2 == 1
        if ref_stack and (oneshell or joined):
            resume = {**resume, "ref_stack": ref_stack}
        if shell_state is None:
            return comments, resume, comment_line
        if shell_state.get("mode") == "heredoc":
            if not (oneshell or joined):
                return comments, resume, comment_line
            strip = "indent" if oneshell \
                else "make-continuation"
            queue = [(delimiter, strip) for delimiter, _s
                     in shell_state["queue"]]
            after = resume
            if shell_state.get("resume") is not None:
                after = {**resume, "shell_state":
                         shell_state["resume"]}
            return comments, _queue_state(queue, after), \
                comment_line
        if not oneshell and joined \
                and shell_state.get("queue") \
                and set(shell_state) <= {"mode", "queue",
                                         "context"}:
            # A joined plain recipe: the lines after the
            # opener are the heredoc body.
            queue = [(delimiter, "make-continuation")
                     for delimiter, _s
                     in shell_state["queue"]]
            return comments, _queue_state(queue, resume), \
                comment_line
        if oneshell or joined \
                or shell_state.get("mode") == "string":
            return comments, {**resume,
                              "shell_state": shell_state}, \
                comment_line
        return comments, resume, comment_line
    i = 0
    while i < len(line):
        if line[i] == "#" and not ref_stack:
            backslashes = 0
            j = i - 1
            while j >= 0 and line[j] == "\\":
                backslashes += 1
                j -= 1
            if backslashes % 2 == 0:
                return [(line[i:], i, len(line))], resume, True
            i += 1
            continue
        i, ref_stack = _make_ref_step(line, i, ref_stack)
    if ref_stack:
        resume = {**resume, "ref_stack": ref_stack}
    return [], resume, False


_SLASH_KINDS = {"rust", "c", "go", "java", "kotlin",
                "swift", "js",
                "slash", "scss", "css"}


def scan_line(kind, line, state, context_free=False):
    if kind in _SLASH_KINDS:
        return _scan_slash(kind, line, state, context_free)
    if kind in ("html", "xml"):
        return _scan_html(line, state, kind)
    if kind == "python":
        return _scan_python(line, state)
    if kind == "toml":
        return _scan_toml(line, state)
    if kind.startswith("shell-"):
        return _scan_shell(kind, line, state)
    if kind == "yaml":
        return _scan_yaml(line, state)
    if kind == "ruby":
        return _scan_ruby(line, state)
    if kind == "perl":
        return _scan_perl(line, state)
    if kind == "awk":
        return _scan_awk(line, state)
    if kind == "docker":
        return _scan_docker(line, state)
    if kind == "systemd":
        return _scan_continuation(line, state, {"#", ";"})
    if kind == "gitignore":
        return _scan_full_line(line, {"#"}, leading_space=False)
    if kind == "ini":
        return _scan_continuation(line, state, {"#", ";"})
    if kind == "make":
        return _scan_make(line, state)
    if kind == "spec":
        return _scan_spec(line, state)
    return [], None, False


_BODY_NUMBERED = re.compile(r"^(?:\d{1,3}[.):]|\(\d{1,3}\))\s+")
_BODY_BULLET = re.compile(r"^[\u2022\u00b7]\s*")
_BODY_DECORATION = re.compile(r"^[_=~*]+")
_BODY_MARKER = re.compile(r"^[+\-><|/\\#;:]+(?=\s|$)")
_BODY_TRAILING_DECORATION = re.compile(r"\s*[_=~*]+$")
_BODY_TRAILING_MARKER = re.compile(r"\s+[-+>]+$")
_BODY_INLINE_CODE = re.compile(r"`[^`]*`")
_BODY_DELIMITERS = re.compile(r"<!--|-->|/\*|\*/|//")
_BODY_INNER_MARKER = re.compile(r"(?<=\s)[#*;](?=\s)")
_BODY_SPACE = re.compile(r"\s+")
_BODY_SLASH_PREFIX = re.compile(r"^/+!?")
_BODY_HASH_PREFIX = re.compile(r"^#+")
_BODY_SEMICOLON_PREFIX = re.compile(r"^;+")


def comment_body(comment):
    # Delimiters are not prose. Matching uses the body, so a
    # phrase split over comment lines matches in the joined
    # bodies; findings quote the original comment text.
    text = comment.strip()
    if text.endswith(("-->", "--!>")):
        text = text[:text.rfind("--")].rstrip()
    if text.endswith("*/"):
        text = text[:-2].rstrip()
    if text.startswith("<!--"):
        text = text[4:]
    if text.startswith("/*"):
        text = text[2:].lstrip("*!")
    elif text.startswith("//"):
        text = _BODY_SLASH_PREFIX.sub("", text)
    elif text.startswith("#"):
        text = _BODY_HASH_PREFIX.sub("", text)
    elif text.startswith(";"):
        text = _BODY_SEMICOLON_PREFIX.sub("", text)
    elif text.startswith("*"):
        text = text[1:]
    # An en/em dash is a hyphen for pattern and wrap purposes.
    text = text.replace("\u2013", "-").replace("\u2014", "-")
    text = text.lstrip()
    # A bounded number of marker layers; an unbounded loop
    # over a marker-dense comment is quadratic.
    for _layer in range(16):
        # Bullet, numbered, and decoration markers on a comment
        # line are not prose: "* ", "1. ", "_ ", "== ", "**".
        stripped = _BODY_NUMBERED.sub("", text)
        stripped = _BODY_BULLET.sub("", stripped)
        stripped = _BODY_DECORATION.sub("", stripped)
        stripped = _BODY_MARKER.sub("", stripped)
        stripped = stripped.lstrip()
        if stripped == text:
            break
        text = stripped
    # Trailing decoration likewise; a single trailing hyphen
    # stays, it is the wrap marker the join variants read.
    text = _BODY_TRAILING_DECORATION.sub("", text)
    text = _BODY_TRAILING_MARKER.sub("", text)
    # Inline code is an identifier, not prose.
    text = _BODY_INLINE_CODE.sub(" ", text)
    # A URL or path token is a name, not prose: a pattern
    # word in its path segments states no narration. The
    # prose around the token still counts.
    text = re.sub(r"\b[a-z][a-z0-9+.-]*://\S+", " ", text,
                  flags=re.I)
    text = re.sub(r"\bwww\.\S+", " ", text, flags=re.I)

    def path_token(match):
        token = match.group(0)
        if "/" not in token:
            return token
        segments = re.split(r"[^A-Za-z0-9_-]+", token)
        if "." in token or any(
                segment.lower() in (
                    "interim", "workaround", "stopgap",
                    "for-now")
                for segment in segments):
            return "name"
        return token

    text = re.sub(r"\S+", path_token, text)
    # A hyphenated naming compound is a name, like the
    # underscore identifier: the interim-cache, the
    # workaround-mode flag, --interim-mode. A compound
    # wrapped at its hyphen keeps the wrap marker on the
    # placeholder, so the joined bodies stay clean. The
    # bare words in prose still count.
    naming = (r"interim|workaround|work-around|stopgap"
              r"|stop-gap|for-now")
    text = re.sub(r"--(?:" + naming + r")\b", "name", text,
                  flags=re.I)
    text = re.sub(
        r"\b(?:" + naming + r")[-.][A-Za-z0-9][\w-]*",
        "name", text, flags=re.I)
    text = re.sub(r"\b(?:" + naming + r")-$", "name-", text,
                  flags=re.I)
    # Delimiter tokens inside a comment are not prose either.
    text = _BODY_DELIMITERS.sub(" ", text)
    text = _BODY_INNER_MARKER.sub(" ", text)
    return _BODY_SPACE.sub(" ", text).strip()


def scan_file(path, lines, context_free=False):
    # lines: [(number, text, added)] in file order. Returns
    # entries (number, comment, added, join_prev). Code after
    # a comment, between same-line comments, or on its own
    # line breaks a run, as does code before a comment that
    # follows a full-line comment. Consecutive trailing
    # comments join as a column: the code before each is its
    # anchor, and a phrase split over the column matches.
    # Blank lines do not break a run. context_free (stdin
    # diffs) enables the block-continuation fallback for
    # hunks that start inside a block comment.
    kind = comment_kind(path)
    if kind is None and lines:
        kind = shebang_kind(lines[0][1])
    if kind is None:
        return []
    entries = []
    state = None
    previous_number = None
    joinable = False
    trailing = False
    for number, text, added in lines:
        if previous_number is not None \
                and number != previous_number + 1:
            state = None
            joinable = False
            trailing = False
        previous_number = number
        if number == 1 and text.startswith("#!") \
                and kind not in ("docker", "systemd"):
            joinable = False
            trailing = False
            continue
        if not text.strip() and not (
                state and state.get("mode") in (
                    "string", "heredoc", "yaml-block", "template",
                    "shell-depth", "shell-cont", "percent",
                    "cdata", "rcdata", "rawtext", "pi",
                    "continuation")):
            # A blank line does not break a comment run; inside
            # a block comment it is comment content.
            continue
        comments, state, comment_line = scan_line(
            kind, text, state, context_free)
        if comments:
            for position, (comment, start, _end) in \
                    enumerate(comments):
                if position:
                    join = not text[comments[position - 1][2]:
                                    start].strip()
                else:
                    join = joinable and (
                        trailing or not text[:start].strip())
                entries.append((number, comment, added, join))
            joinable = not text[comments[-1][2]:].strip()
            # Trailing means non-comment text before the last
            # comment on the line.
            before = []
            cursor = 0
            for _comment, start, end in comments:
                before.append(text[cursor:start])
                cursor = end
            trailing = bool("".join(before).strip())
        elif comment_line:
            joinable = True
        else:
            joinable = False
            trailing = False
    return entries

def check_entries(by_file):
    findings = []
    # Each comment body is read once, for the single-entry
    # check and for every joined variant of its run.
    bodies_by_file = {
        path: [comment_body(entry[1]) for entry in entries]
        for path, entries in by_file.items()}
    for path, entries in by_file.items():
        for index, (number, comment, added, _join) in \
                enumerate(entries):
            if not added:
                continue
            labels = []
            for label, _match in pattern_matches(
                    bodies_by_file[path][index]):
                if label not in labels:
                    labels.append(label)
            for label in labels:
                findings.append((path, number, label,
                                 comment.strip()))
    for path, entries in by_file.items():
        # A run is a chain of entries joined to their
        # predecessor: same-line comments and comment lines
        # with only blank lines between them.
        runs = []
        for index, entry in enumerate(entries):
            if runs and entry[3]:
                runs[-1].append(index)
            else:
                runs.append([index])
        reported = set()
        for run in runs:
            if len(run) < 2:
                continue
            bodies = [(index, bodies_by_file[path][index])
                      for index in run]
            bodies = [(index, body) for index, body in bodies
                      if body]
            if len(bodies) < 2:
                continue
            # Three joins: spaced, dehyphenated (a word
            # wrapped with a trailing hyphen rejoins whole),
            # and hyphen-as-space (a phrase wrapped there).
            # The dehyphenated variants differ from the
            # spaced join only where a body ends in a hyphen.
            modes = (False, True, "space") if any(
                body.endswith("-") for _index, body in bodies) \
                else (False,)
            variants = []
            for dehyphenate in modes:
                parts = []
                segments = []
                offset = 0
                for position, (index, body) in enumerate(bodies):
                    if position:
                        previous = bodies[position - 1][1]
                        if dehyphenate and previous.endswith("-") \
                                and parts:
                            if dehyphenate == "space":
                                parts[-1] = parts[-1][:-1] + " "
                            else:
                                parts[-1] = parts[-1][:-1]
                                offset -= 1
                                segments[-1] = (segments[-1][0],
                                                offset,
                                                segments[-1][2])
                        else:
                            parts.append(" ")
                            offset += 1
                    segments.append((offset, offset + len(body),
                                     index))
                    parts.append(body)
                    offset += len(body)
                variants.append(("".join(parts), segments))
            for joined, segments in variants:
                starts = [segment[0] for segment in segments]
                for label, match in pattern_matches(joined):
                    # The segments a match touches, by bisect:
                    # scanning every segment per match is
                    # quadratic on a long comment run.
                    first = max(bisect.bisect_right(
                        starts, match.start()) - 1, 0)
                    last = bisect.bisect_left(
                        starts, match.end())
                    span = [index
                            for seg_start, seg_end, index
                            in segments[first:last]
                            if seg_start < match.end()
                            and match.start() < seg_end]
                    if len(span) < 2:
                        continue
                    if not any(entries[index][2] for index in span):
                        continue
                    number = next(entries[index][0]
                                  for index in span
                                  if entries[index][2])
                    key = (path, number, label)
                    if key in reported:
                        continue
                    reported.add(key)
                    original = " ".join(
                        entries[index][1].strip()
                        for index in range(span[0], span[-1] + 1)
                        if entries[index][1].strip())
                    findings.append((path, number, label, original))
    findings.sort(key=lambda finding: (finding[0], finding[1]))
    deduped = []
    seen = set()
    for finding in findings:
        key = finding[:3]
        if key in seen:
            continue
        seen.add(key)
        deduped.append(finding)
    return deduped


def _unquote_path(target):
    # A C-quoted diff path: "..." with backslash escapes and
    # octal bytes for non-ASCII names.
    if not (target.startswith('"') and target.endswith('"')
            and len(target) >= 2):
        return target
    raw = target[1:-1]
    out = bytearray()
    i = 0
    escapes = {"n": 10, "t": 9, '"': 34, "\\": 92, "a": 7,
               "b": 8, "f": 12, "r": 13, "v": 11}
    while i < len(raw):
        if raw[i] == "\\" and i + 1 < len(raw):
            nxt = raw[i + 1]
            if nxt in escapes:
                out.append(escapes[nxt])
                i += 2
                continue
            octal = re.match(r"[0-7]{1,3}", raw[i + 1:])
            if octal:
                out.append(int(octal.group(0), 8) & 0xFF)
                i += 1 + len(octal.group(0))
                continue
        out.extend(raw[i].encode("utf-8", "surrogateescape"))
        i += 1
    return bytes(out).decode("utf-8", "surrogateescape")


def _split_lines(text):
    # Split on \n only, dropping one trailing \r per line.
    # str.splitlines also splits on form feed, vertical tab,
    # and U+2028/U+2029, which git does not count as lines;
    # enumeration after one would miss the added numbers.
    lines = text.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    return [line[:-1] if line.endswith("\r") else line
            for line in lines]


def parse_diff(text):
    # Returns (by_file, saw_diff, malformed): by_file maps
    # path to [(number, line, added)] for context and added
    # lines. Hunk line counts decide where a hunk ends, so
    # +++ / --- lines inside a hunk are content, and a plain
    # unified diff without a diff --git header parses. A
    # malformed or truncated hunk is malformed input.
    by_file = {}
    path = None
    new_mode = None
    new_line = None
    old_left = 0
    new_left = 0
    pending_old = False
    saw_diff = False
    malformed = False
    for raw in _split_lines(text):
        if old_left or new_left:
            # Inside a hunk, counts are authoritative.
            if raw.startswith("\\"):
                continue
            if raw.startswith("+") and new_left:
                if path is not None:
                    by_file.setdefault(path, []).append(
                        (new_line, raw[1:], True))
                new_line += 1
                new_left -= 1
            elif raw.startswith("-") and old_left:
                old_left -= 1
            elif (raw.startswith(" ") or raw == "") \
                    and old_left and new_left:
                if path is not None:
                    by_file.setdefault(path, []).append(
                        (new_line, raw[1:], False))
                new_line += 1
                old_left -= 1
                new_left -= 1
            else:
                malformed = True
                old_left = new_left = 0
            continue
        if raw.startswith("diff --git "):
            saw_diff = True
            path = None
            new_mode = None
            pending_old = False
        elif raw.startswith(("new file mode ", "new mode ")):
            # A symlink target or gitlink is not file
            # content, in stdin mode as in git mode.
            new_mode = raw.rsplit(" ", 1)[-1].strip()
        elif raw.startswith("--- "):
            pending_old = True
        elif raw.startswith("+++ ") and pending_old:
            saw_diff = True
            pending_old = False
            target = raw[4:].strip()
            if target.startswith('"'):
                # Quoted path may itself contain spaces/tabs.
                end = 1
                while end < len(target):
                    if target[end] == "\\":
                        end += 2
                        continue
                    if target[end] == '"':
                        break
                    end += 1
                target = _unquote_path(target[:end + 1])
            else:
                target = target.split("\t")[0]
            if target == "/dev/null" or new_mode in (
                    "120000", "160000"):
                path = None
            else:
                path = target[2:] if target.startswith("b/") \
                    else target
        elif raw.startswith("@@"):
            match = re.match(
                r"@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@",
                raw)
            if not match or (path is None and not saw_diff):
                malformed = True
                continue
            saw_diff = True
            pending_old = False
            old_left = int(match.group(2)) \
                if match.group(2) is not None else 1
            new_line = int(match.group(3))
            new_left = int(match.group(4)) \
                if match.group(4) is not None else 1
            if path is None:
                # A hunk for a deleted file: consume its
                # lines, scan nothing.
                pass
        elif raw[:1] in ("+", "-") and saw_diff:
            # A content line outside any hunk.
            malformed = True
    if old_left or new_left:
        malformed = True
    return by_file, saw_diff, malformed


def check_diff_text(text):
    by_file, _saw, _bad = parse_diff(text)
    entries = {path: scan_file(path, lines, context_free=True)
               for path, lines in by_file.items()}
    return check_entries(entries)


def _git(args):
    return subprocess.run(["git", *args], capture_output=True,
                          text=True, encoding="utf-8",
                          errors="surrogateescape", check=False)


def _ls_files(args):
    result = subprocess.run(["git", "ls-files", "-z", *args],
                            capture_output=True, check=False)
    if result.returncode != 0:
        print(result.stderr.decode("utf-8", "replace").strip(),
              file=sys.stderr)
        return None
    raw = result.stdout.decode("utf-8", "surrogateescape")
    return [path for path in raw.split("\0") if path]


def _scan_disk(path, added_numbers=None):
    # Entries for a worktree file, [] for a symlink, a deleted
    # path, or a non-file (a submodule directory), and None
    # for a read error: an unreadable file is an error, never
    # a silent pass.
    if os.path.islink(path) or not os.path.isfile(path):
        # A symlink target outside the tree is not tree
        # content; its lines are never quoted.
        return []
    try:
        with open(path, encoding="utf-8",
                  errors="surrogateescape") as handle:
            lines = _split_lines(handle.read())
    except FileNotFoundError:
        return []
    except OSError as error:
        print(f"{path}: {error.strerror or error}",
              file=sys.stderr)
        return None
    numbered = [(number, line,
                 added_numbers is None or number in added_numbers)
                for number, line in enumerate(lines, 1)]
    return scan_file(path, numbered)


def check_tree():
    paths = _ls_files(["--cached", "--others",
                       "--exclude-standard"])
    if paths is None:
        return None
    by_file = {}
    for path in sorted(set(paths)):
        if not os.path.isfile(path):
            # A deleted tracked path or a submodule: nothing
            # to scan, and the rest of the tree still counts.
            continue
        entries = _scan_disk(path)
        if entries is None:
            return None
        if entries:
            by_file[path] = entries
    return check_entries(by_file)


def _diff_added(text):
    by_file, _saw, _bad = parse_diff(text)
    return {path: {number for number, _line, added in lines
                   if added}
            for path, lines in by_file.items()}


def _raw_modes(args):
    # path -> new mode from a raw diff, or None on git error.
    # A gitlink (160000) has no blob at head:path and a symlink
    # (120000) blob is its target text; neither is scanned.
    result = _git(["-c", "core.quotepath=false", "diff",
                   "--raw", "-z", "--no-color", *args])
    if result.returncode != 0:
        print(result.stderr.strip(), file=sys.stderr)
        return None
    modes = {}
    fields = result.stdout.split("\0")
    index = 0
    while index < len(fields):
        header = fields[index]
        index += 1
        if not header.startswith(":"):
            continue
        parts = header[1:].split()
        if len(parts) < 5 or index >= len(fields):
            continue
        status = parts[4]
        path = fields[index]
        index += 1
        if status[:1] in ("R", "C") and index < len(fields):
            path = fields[index]
            index += 1
        modes[path] = parts[1]
    return modes


def check_git(base, head):
    args = ["-c", "core.quotepath=false", "diff",
            "--unified=0", "--no-color"]
    result = _git([*args, f"{base}...{head}"])
    diff_args = [f"{base}...{head}"]
    if result.returncode != 0 and re.fullmatch(r"0+", base):
        # A push creating the branch reports an all-zero base:
        # diff against the empty tree.
        empty = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"
        result = _git([*args, empty, head])
        diff_args = [empty, head]
    if result.returncode != 0:
        print(result.stderr.strip(), file=sys.stderr)
        return None
    modes = _raw_modes(diff_args)
    if modes is None:
        return None
    by_file = {}
    for path, added in _diff_added(result.stdout).items():
        if not added or modes.get(path) in ("160000", "120000"):
            continue
        show = _git(["show", f"{head}:{path}"])
        if show.returncode != 0:
            print(show.stderr.strip(), file=sys.stderr)
            return None
        lines = [(number, line, number in added)
                 for number, line in enumerate(
                     _split_lines(show.stdout), 1)]
        entries = scan_file(path, lines)
        if entries:
            by_file[path] = entries
    return check_entries(by_file)


def _merge_findings(groups):
    findings = []
    seen = set()
    for group in groups:
        for finding in group:
            if finding[:3] not in seen:
                seen.add(finding[:3])
                findings.append(finding)
    findings.sort(key=lambda finding: (finding[0], finding[1]))
    return findings


def check_worktree(base):
    # The local gate: worktree against base, index against
    # base (the staged blob, so a staged line restored clean
    # in the worktree still counts), and untracked files.
    args = ["-c", "core.quotepath=false", "diff",
            "--unified=0", "--no-color"]
    groups = []
    result = _git([*args, base, "--"])
    if result.returncode != 0:
        print(result.stderr.strip(), file=sys.stderr)
        return None
    by_file = {}
    for path, added in _diff_added(result.stdout).items():
        if not added or not os.path.isfile(path):
            continue
        entries = _scan_disk(path, added)
        if entries is None:
            return None
        if entries:
            by_file[path] = entries
    groups.append(check_entries(by_file))
    result = _git([*args, "--cached", base, "--"])
    if result.returncode != 0:
        print(result.stderr.strip(), file=sys.stderr)
        return None
    modes = _raw_modes(["--cached", base, "--"])
    if modes is None:
        return None
    by_file = {}
    for path, added in _diff_added(result.stdout).items():
        if not added or modes.get(path) in ("160000", "120000"):
            continue
        show = _git(["show", f":{path}"])
        if show.returncode != 0:
            print(show.stderr.strip(), file=sys.stderr)
            return None
        lines = [(number, line, number in added)
                 for number, line in enumerate(
                     _split_lines(show.stdout), 1)]
        entries = scan_file(path, lines)
        if entries:
            by_file[path] = entries
    groups.append(check_entries(by_file))
    untracked = _ls_files(["--others", "--exclude-standard"])
    if untracked is None:
        return None
    by_file = {}
    for path in untracked:
        if not os.path.isfile(path):
            continue
        entries = _scan_disk(path)
        if entries is None:
            return None
        if entries:
            by_file[path] = entries
    groups.append(check_entries(by_file))
    return _merge_findings(groups)

def main(argv):
    sys.stdout.reconfigure(errors="surrogateescape")
    if argv == ["--stdin"]:
        text = sys.stdin.read()
        if text.strip():
            _by_file, saw_diff, malformed = parse_diff(text)
            if malformed or not saw_diff:
                print("stdin diff is malformed" if malformed
                      else "stdin is not a unified diff",
                      file=sys.stderr)
                return 2
        findings = check_diff_text(text)
    elif argv == ["--tree"]:
        findings = check_tree()
        if findings is None:
            return 2
    elif argv and argv[0] == "--worktree" and len(argv) <= 2:
        findings = check_worktree(
            argv[1] if len(argv) == 2 else "origin/main")
        if findings is None:
            return 2
    elif 1 <= len(argv) <= 2 and not argv[0].startswith("-"):
        findings = check_git(argv[0],
                             argv[1] if len(argv) == 2 else "HEAD")
        if findings is None:
            return 2
    else:
        print(__doc__.strip().split("Usage:")[1].strip(),
              file=sys.stderr)
        return 2
    for path, number, label, comment in findings:
        print(f"{path}:{number}: {label}: {comment}")
    if findings:
        print("Comments state current fact and why; move state "
              "commentary to the pull-request body.",
              file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
