#!/usr/bin/env python3
"""Shared-ci pin parser for the maintenance workflow's pin-bump job.

Both pin-bump commands run this script so detection (``current``)
and rewriting (``update``) share one parser: a pin shape one
command sees, the other sees too, and a shape neither handles
fails explicitly instead of staying invisible.

  python3 scripts/pin-bump-shared-ci.py current
  LATEST=vX.Y.Z SHA=<40 hex> python3 scripts/pin-bump-shared-ci.py update

Pins are the ``uses:`` lines for geckonia/shared-ci-actions and
any checkout ``ref:`` for that repository, in block or flow
mapping form and whatever key order. The current pin is the
oldest version across both forms, so a single stale pin still
triggers the bump; the update rewrites every pin and refuses to
leave one behind.
"""

import os
import re
import sys
from pathlib import Path

VERSION = re.compile(r"v[0-9]+\.[0-9]+\.[0-9]+")
USES_ANY = re.compile(
    r"^[ \t]*-?[ \t]*uses:[ \t]*[\"']?"
    r"geckonia/shared-ci-actions(?:/[^@\s\"']+)?@([^\s#\"']+)"
    r"(?:[\"']?[ \t]*#[ \t]*(\S+))?",
    re.I | re.M,
)
REPO = re.compile(
    r"^([ ]*)[\"']?repository[\"']?:[ \t]*[\"']?geckonia/shared-ci-actions"
    r"(?:\.git)?(?![\w.-])[\"']?[ \t]*(?:#.*)?$",
    re.I,
)
REF_ANY = re.compile(
    r"^([ ]*)[\"']?ref[\"']?:[ \t]*[\"']?([^\s#\"']+)[\"']?"
    r"(?:[ \t]*#[ \t]*(\S+))?",
    re.I,
)
FLOW_REPO = re.compile(
    r"[\"']?repository[\"']?:[ \t]*[\"']?geckonia/shared-ci-actions(?:\.git)?(?![\w.-])[\"']?",
    re.I,
)
FLOW_REF = re.compile(r"(?<![\w-])([\"']?ref[\"']?:[ \t]*[\"']?)([^\s,}\"']+)", re.I)
FLOW_USES = re.compile(
    r"(?<![\w-])([\"']?uses[\"']?:[ \t]*[\"']?geckonia/shared-ci-actions"
    r"(?:/[^@\s\"',}]+)?@)([^\s#\"',}]+)",
    re.I,
)
COMMENT = re.compile(r"#[ \t]*(\S+)")
# Flow-mapping checkout shapes handled on one line: a with: flow
# mapping, a repository: key inside a flow mapping, or a whole
# flow step (- { uses: ..., with: { repository: ..., ref: ... } }).
FLOW_STEP = re.compile(
    r"[ \t]*(?:-[ \t]*\{|-?[ \t]*with[ \t]*:[ \t]*\{"
    r"|[\"']?repository[\"']?[ \t]*:|steps[ \t]*:[ \t]*\[?[ \t]*\{)",
    re.I,
)
MENTION = re.compile(r"[ \t]*(?:#|-?[ \t]*(?:run|name)[ \t]*:)", re.I)


def _comment_start(line):
    """Index of the trailing comment #, respecting quoted
    scalars (a # inside quotes is not a comment), or None."""
    quote = None
    i = 0
    while i < len(line):
        char = line[i]
        if quote:
            if char == quote:
                if quote == "'" and line[i : i + 2] == "''":
                    i += 1
                else:
                    quote = None
            elif char == "\\" and quote == '"':
                i += 1
        elif char in ("\"", "'"):
            quote = char
        elif char == "#" and (i == 0 or line[i - 1] in " 	"):
            return i
        i += 1
    return None


def _before_comment(line, match):
    start = _comment_start(line)
    return start is None or match.start() < start


def _trailing_comment(line):
    start = _comment_start(line)
    if start is None:
        return None
    match = COMMENT.match(line, start)
    return match.group(1) if match else None


def _flow_ref(line):
    """FLOW_REF match scoped to the with: flow mapping when one
    is present, so a ref: key elsewhere on the step (env:) is
    not mistaken for the checkout ref."""
    with_flow = re.search(r"(?<![\w-])[\"']?with[\"']?[ \t]*:[ \t]*\{", line, re.I)
    if not with_flow:
        return FLOW_REF.search(line)
    depth = 0
    for i in range(with_flow.end() - 1, len(line)):
        if line[i] == "{":
            depth += 1
        elif line[i] == "}":
            depth -= 1
            if depth == 0:
                return FLOW_REF.search(line, with_flow.end(), i)
    return FLOW_REF.search(line, with_flow.end())


def line_pins(lines):
    """(line index, value, comment, flow, kind) for every shared-ci
    checkout ref and flow-step uses pin, whatever order the
    with: keys are in."""
    pins = []
    seen = set()
    for index, line in enumerate(lines):
        repo = REPO.match(line)
        if repo:
            indent = len(repo.group(1))
            lo = index
            while lo > 0:
                prev = lines[lo - 1]
                if prev.strip() and not prev.lstrip().startswith("#"):
                    if len(prev) - len(prev.lstrip(" ")) < indent:
                        break
                lo -= 1
            hi = index + 1
            while hi < len(lines):
                nxt = lines[hi]
                if nxt.strip() and not nxt.lstrip().startswith("#"):
                    if len(nxt) - len(nxt.lstrip(" ")) < indent:
                        break
                hi += 1
            refs = []
            for i in range(lo, hi):
                match = REF_ANY.match(lines[i])
                if match and len(match.group(1)) == indent:
                    refs.append((i, match))
            if not refs:
                sys.exit("shared-ci checkout without a ref pin")
            for i, match in refs:
                if i not in seen:
                    seen.add(i)
                    pins.append((i, match.group(2), match.group(3), False, "checkout"))
        elif (
            len([m for m in FLOW_REPO.finditer(line) if _before_comment(line, m)]) > 1
            and not MENTION.match(line)
        ):
            sys.exit("shared-ci checkout in unsupported shape: multiple on one line")
        elif any(
            _before_comment(line, m) for m in FLOW_REPO.finditer(line)
        ) and not MENTION.match(line):
            if not FLOW_STEP.match(line):
                # A mapping/step-shaped line naming the repository
                # in a shape the parser does not handle must fail
                # explicitly, never stay invisible; prose and
                # script mentions are not checkout pins.
                if re.match(
                    r"[ \t]*(?:-|[\"']?(?:uses|with|repository|ref|steps)[\"']?[ \t]*:|\{)",
                    line,
                    re.I,
                ):
                    sys.exit(
                        f"shared-ci checkout in unsupported shape: {line.strip()}"
                    )
                continue
            if "{" not in line or "}" not in line:
                sys.exit("shared-ci checkout in multi-line flow mapping")
            ref = _flow_ref(line)
            if not ref:
                sys.exit("shared-ci checkout without a ref pin")
            comment = _trailing_comment(line)
            pins.append(
                (
                    index,
                    ref.group(2),
                    comment,
                    True,
                    "checkout",
                )
            )
    # Flow-step uses pins (- { uses: geckonia/shared-ci-actions/... })
    # are invisible to the line-anchored USES_ANY; enumerate them
    # here so they are handled like flow checkouts, never silent.
    for index, line in enumerate(lines):
        if MENTION.match(line) or USES_ANY.match(line):
            continue
        for match in FLOW_USES.finditer(line):
            if not _before_comment(line, match):
                continue
            if "{" not in line[: match.start()]:
                sys.exit(
                    f"shared-ci uses pin in unsupported shape: {line.strip()}"
                )
            comment = _trailing_comment(line)
            pins.append(
                (
                    index,
                    match.group(2),
                    comment,
                    True,
                    "uses",
                )
            )
    return pins


def workflow_files():
    return sorted(
        list(Path(".github/workflows").glob("*.yml"))
        + list(Path(".github/workflows").glob("*.yaml"))
    )


def pins_in(text):
    """(value, comment) for every shared-ci pin in one workflow."""
    pins = [(m.group(1), m.group(2)) for m in USES_ANY.finditer(text)]
    pins += [
        (value, comment) for _, value, comment, _flow, _kind in line_pins(text.splitlines())
    ]
    return pins


def current():
    versions = []
    for path in workflow_files():
        text = path.open(encoding="utf-8", newline="").read()
        for value, comment in pins_in(text):
            if not (re.fullmatch(r"[0-9a-f]{7,40}", value) or VERSION.fullmatch(value)):
                sys.exit(f"{path}: unsupported shared-ci pin value: {value}")
            if comment and VERSION.fullmatch(comment):
                if VERSION.fullmatch(value) and value != comment:
                    sys.exit(
                        f"{path}: shared-ci pin {value} disagrees "
                        f"with its version comment {comment}"
                    )
                versions.append(comment)
            elif VERSION.fullmatch(value):
                versions.append(value)
            else:
                sys.exit(f"{path}: shared-ci pin has no version: {value}")
    if not versions:
        sys.exit("no shared-ci pins found")
    # The oldest pin across both forms: a stale checkout ref alone
    # must still trigger the bump.
    print(min(versions, key=lambda v: tuple(int(p) for p in v[1:].split("."))))


def update():
    latest = os.environ["LATEST"]
    sha = os.environ["SHA"]
    if not VERSION.fullmatch(latest):
        sys.exit(f"LATEST is not a release tag: {latest!r}")
    if not re.fullmatch(r"[0-9a-f]{40}", sha):
        sys.exit(f"SHA is not a commit sha: {sha!r}")

    uses_strict = re.compile(
        r"^([ \t]*-?[ \t]*uses:[ \t]*)([\"']?)"
        r"(geckonia/shared-ci-actions(?:/[^@\s\"']+)?@)"
        r"([^\s#\"']+)[\"']?(?:[ \t]*#[ \t]*(\S+))?[ \t]*\r?$",
        re.I | re.M,
    )
    ref_strict = re.compile(
        r"^([ ]*)[\"']?ref[\"']?:[ \t]*[\"']?[^\s#\"']+[\"']?"
        r"(?:[ \t]*#[ \t]*(\S+))?[ \t]*$",
        re.I,
    )

    def rewritable(comment):
        return comment is None or VERSION.fullmatch(comment) is not None

    workflows = workflow_files()
    if not workflows:
        sys.exit("no workflow files under .github/workflows")

    # Rewrite and validate every file before writing any of them:
    # a pin the rewrite cannot bring to the target (a tag-form or
    # reordered checkout it still misses, a prose comment, a
    # missing ref) fails the bump with the tree untouched.
    pending = []
    rewrites = 0
    for path in workflows:
        text = path.open(encoding="utf-8", newline="").read()
        pins_before = pins_in(text)
        if not pins_before:
            continue
        for value, _comment in pins_before:
            if not (re.fullmatch(r"[0-9a-f]{7,40}", value) or VERSION.fullmatch(value)):
                sys.exit(f"{path}: unsupported shared-ci pin value: {value}")

        def uses_sub(match):
            nonlocal rewrites
            if not rewritable(match.group(5)):
                return match.group(0)
            rewrites += 1
            quote = match.group(2)
            return f"{match.group(1)}{quote}{match.group(3)}{sha}{quote} # {latest}"

        new = uses_strict.sub(uses_sub, text)
        lines = new.splitlines()
        for index, _value, comment, flow, kind in line_pins(lines):
            if not rewritable(comment):
                continue
            if flow:
                if kind == "checkout":
                    ref = _flow_ref(lines[index])
                    line = (
                        lines[index][: ref.start(2)] + sha + lines[index][ref.end(2) :]
                    )
                else:
                    line, _n = FLOW_USES.subn(rf"\g<1>{sha}", lines[index])
                if comment:
                    line = re.sub(r"#[ \t]*\S+[ \t]*$", f"# {latest}", line)
                elif not line.rstrip().endswith(f"# {latest}"):
                    line = f"{line} # {latest}"
                lines[index] = line
                rewrites += 1
            else:
                strict = ref_strict.match(lines[index])
                if strict:
                    indent = strict.group(1)
                    lines[index] = f"{indent}ref: {sha} # {latest}"
                    rewrites += 1
        endings = [piece[len(piece.rstrip("\r\n")) :] for piece in text.splitlines(True)]
        if len(endings) == len(lines):
            new = "".join(line + ending for line, ending in zip(lines, endings))
        else:
            newline = "\r\n" if "\r\n" in text else "\n"
            new = newline.join(lines) + (newline if text.endswith("\n") else "")

        for value, comment in pins_in(new):
            if value != sha or comment != latest:
                sys.exit(
                    f"{path}: shared-ci pin left at {value} # {comment}, "
                    f"target is {sha} # {latest}"
                )
        if new != text:
            pending.append((path, new))

    if rewrites == 0:
        sys.exit("no shared-ci pins rewritten")
    for path, new in pending:
        path.open("w", encoding="utf-8", newline="").write(new)
    print(
        f"rewrote {rewrites} shared-ci pins to {latest} "
        f"({sha}) in {len(pending)} changed files"
    )


if __name__ == "__main__":
    if len(sys.argv) != 2 or sys.argv[1] not in ("current", "update"):
        sys.exit("usage: pin-bump-shared-ci.py current|update")
    {"current": current, "update": update}[sys.argv[1]]()
