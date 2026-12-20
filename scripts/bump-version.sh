#!/usr/bin/env bash
# Move every release-version surface to a new version in one step.
#
# Usage: scripts/bump-version.sh X.Y.Z
#
# [workspace.package] in Cargo.toml is the single source of the
# release version; the root package, freshcrab-api and freshcrab-ui
# inherit it with `version.workspace = true`, so the version surfaces
# are exactly three: that one workspace line, the freshcrab,
# freshcrab-api and freshcrab-ui entries in Cargo.lock, and the man
# pages under man/, which stamp the version in their `.TH` header.
# README.md and docs/ carry no version copy: the published image is
# named with the placeholder tag `ghcr.io/geckonia/freshcrab:vX.Y.Z`
# and the reader substitutes the latest release, so there is no doc
# sentence to rewrite and no doc tag that can lag a release. The
# stale check below is scoped to the release surfaces enumerated
# at the check itself — docs/, contrib/, completions/, man/ and
# scripts/ whole, markdown and changelog-style doc names anywhere,
# and plain-text/markup/shell doc files outside source, test and
# CI trees — and confirms no old version copy survives there.
# That enumeration is the bound: code, tests, CI configuration and
# config/data files (YAML, JSON, TOML, Dockerfile and the like)
# outside those surfaces carry unrelated versions that can equal
# this repo's by coincidence, so they are not grepped for the old
# version. A second check refuses a concrete tag or digest pin on
# any freshcrab-prefixed image name anywhere outside source and
# test trees — and in the release dirs whole, where a nested src/,
# tests/ or build.rs is still a published surface — at any age and
# precision: the placeholder is the only version form the docs may
# carry, so a concrete tag or digest is a pinned copy whether it
# lags the old version, equals
# it, or runs ahead. Both checks scan tracked and untracked
# non-ignored files with backslash-newline continuations joined,
# so a reference split across a shell continuation line is seen
# whole, and a symlinked surface is scanned through the link
# under its link path; other shell spellings (quote
# concatenation and the like) are outside the bound.
# The script rewrites the workspace line
# and regenerates the pages, then verifies the result, so a
# half-applied bump fails here rather than riding along in a
# version-bump PR. A manifest that stops inheriting the workspace
# version fails closed before anything is edited: a literal version
# beside the workspace one is a second copy this script does not own.
set -euo pipefail

# No leading zeros: Cargo rejects them, and only after the tree is edited.
semver='^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$'

new="${1:-}"
if [ $# -ne 1 ] || ! [[ "$new" =~ $semver ]]; then
  echo "usage: $0 X.Y.Z" >&2
  exit 2
fi

cd "$(git rev-parse --show-toplevel)"

# Standalone robustness: the tree must be clean before the bump.
# (In the release workflow the checkout is fresh, so the precondition
# is a no-op there; it protects a developer running the script by hand.)
if [ -n "$(git status --porcelain)" ]; then
  echo "refusing to bump: the tree has uncommitted changes" >&2
  exit 1
fi

# One EXIT cleanup for the whole script: it removes every tempfile
# the script creates and, on any nonzero exit, restores the four
# version surfaces. EXIT (not ERR) is what makes explicit `exit 1`
# validation failures restore too — ERR never fires for an explicit
# exit, so a post-edit drift/mismatch/stale failure would leave a
# dirty tree behind. Installed after the clean-tree precondition: a
# failure before this point has edited nothing, so there is nothing
# to restore.
stale_tmp=""
tag_tmp=""
gen_tmp=""
cleanup() {
  local rc=$?
  if [ -n "$stale_tmp" ]; then rm -f "$stale_tmp"; fi
  if [ -n "$tag_tmp" ]; then rm -f "$tag_tmp"; fi
  if [ -n "$gen_tmp" ]; then rm -rf "$gen_tmp"; fi
  if [ "$rc" -ne 0 ]; then
    # One file at a time: a single checkout naming a surface that is
    # not in the index (no Cargo.lock yet, say) restores neither.
    git checkout -- Cargo.toml 2>/dev/null || true
    git checkout -- crates/freshcrab-api/Cargo.toml 2>/dev/null || true
    git checkout -- crates/freshcrab-ui/Cargo.toml 2>/dev/null || true
    git checkout -- Cargo.lock 2>/dev/null || true
    # The regenerated pages are restored the same way. The tree was
    # clean at entry (see the precondition above), so any untracked
    # file under man/ was created by this run and is removed with it.
    git checkout -- man/ 2>/dev/null || true
    git clean -f man/ 2>/dev/null || true
  fi
}
trap cleanup EXIT

# Manifests are parsed with tomllib (python3.11+), not pattern-matched:
# every form TOML accepts — quoted keys and table headers, either
# quote style, dotted keys, inline tables, a literal hidden behind a
# multiline string — reads the same way cargo reads it, and a
# duplicated key is a parse error. A parse failure, a missing table
# or a non-string version yields nothing and fails closed below
# (same rule as scripts/check-workspace-version.sh). The decoded version
# is validated with a fullmatch before it is printed: the caller
# reads it through shell command substitution, which strips
# trailing newlines, so a version carrying one would otherwise
# read as a clean X.Y.Z.
workspace_version() {
  python3 - <<'PYEOF'
import re
import tomllib

try:
    with open("Cargo.toml", "rb") as fh:
        version = tomllib.load(fh)["workspace"]["package"]["version"]
except Exception:
    raise SystemExit(0)
if isinstance(version, str) and re.fullmatch(
    r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)", version
):
    print(version)
PYEOF
}

# A manifest inherits exactly when its package version is the
# inheritance table and nothing else: `version.workspace = true` in
# any TOML spelling parses to that table, a literal version parses
# to a string, and a literal beside the inheritance line does not
# parse at all. The bool check is exact: `version.workspace = 1`
# parses to an int, which cargo rejects and Python would equate
# with True.
inherits_workspace_version() {
  python3 - "$1" <<'PYEOF'
import sys
import tomllib

try:
    with open(sys.argv[1], "rb") as fh:
        version = tomllib.load(fh)["package"]["version"]
except Exception:
    raise SystemExit(1)
ok = (
    isinstance(version, dict)
    and len(version) == 1
    and version.get("workspace") is True
)
raise SystemExit(0 if ok else 1)
PYEOF
}

old=$(workspace_version)
# Count lines, empty ones included: an empty version, or one
# carrying a newline, is not a single X.Y.Z version.
if [ "$(printf '%s\n' "$old" | grep -c '' || true)" -ne 1 ] || ! [[ "$old" =~ $semver ]]; then
  echo "no single X.Y.Z [workspace.package] version found in Cargo.toml (got '$old')" >&2
  exit 1
fi
for manifest in Cargo.toml crates/freshcrab-api/Cargo.toml crates/freshcrab-ui/Cargo.toml; do
  if ! inherits_workspace_version "$manifest"; then
    echo "$manifest does not inherit the workspace version (expected version.workspace = true in [package], no literal version)" >&2
    exit 1
  fi
done

# Lock entries are parsed with tomllib like the manifests, scoped
# to the exact package name so the freshcrab entry can never satisfy
# the freshcrab-api read or the reverse. A second lock entry under a
# workspace crate's name (a registry dependency that happens to
# share it) would make the read ambiguous: which entry cargo moves
# is then not the one verified. Refuse anything but exactly one
# entry per crate, in any TOML spelling of the name line. Each
# decoded version is validated with a fullmatch before it is
# printed, for the same command-substitution reason as the
# workspace version above; an invalid version prints empty, so
# the entry still counts here and fails the X.Y.Z check below
# instead of vanishing from the count.
read_lock_entries() {
  python3 - <<'PYEOF'
import re
import tomllib

try:
    with open("Cargo.lock", "rb") as fh:
        packages = tomllib.load(fh)["package"]
except Exception:
    raise SystemExit(0)
for package in packages:
    if isinstance(package, dict) and package.get("name") in (
        "freshcrab",
        "freshcrab-api",
        "freshcrab-ui",
    ):
        version = package.get("version", "")
        if not isinstance(version, str) or not re.fullmatch(
            r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)", version
        ):
            version = ""
        print(package["name"], version)
PYEOF
}
lock_entries=$(read_lock_entries)
lock_version() {
  printf '%s\n' "$lock_entries" | sed -n "s/^$1 //p"
}
for crate in freshcrab freshcrab-api freshcrab-ui; do
  entries=$(printf '%s\n' "$lock_entries" | grep -c "^$crate " || true)
  if [ "$entries" -ne 1 ]; then
    echo "expected exactly one Cargo.lock entry for $crate (got $entries)" >&2
    exit 1
  fi
done
locked_old=$(lock_version freshcrab)
api_locked_old=$(lock_version freshcrab-api)
ui_locked_old=$(lock_version freshcrab-ui)
if ! [[ "$locked_old" =~ $semver ]] || ! [[ "$api_locked_old" =~ $semver ]] || ! [[ "$ui_locked_old" =~ $semver ]]; then
  echo "no X.Y.Z lock entries found in Cargo.lock (got freshcrab=$locked_old freshcrab-api=$api_locked_old freshcrab-ui=$ui_locked_old)" >&2
  exit 1
fi

# Numeric X.Y.Z comparison, portable unlike sort -V. Components
# compare by length, then lexically: both sides passed the semver
# check above (no leading zeros), so that is numeric order at any
# magnitude, where bash arithmetic would overflow and wrap a huge
# component negative. version_gt A B succeeds exactly when A > B.
component_gt() {
  if [ "${#1}" -ne "${#2}" ]; then
    [ "${#1}" -gt "${#2}" ]
  else
    [[ "$1" > "$2" ]]
  fi
}
version_gt() {
  local a1 a2 a3 b1 b2 b3
  IFS=. read -r a1 a2 a3 <<<"$1"
  IFS=. read -r b1 b2 b3 <<<"$2"
  if [ "$a1" != "$b1" ]; then
    component_gt "$a1" "$b1"
  elif [ "$a2" != "$b2" ]; then
    component_gt "$a2" "$b2"
  else
    component_gt "$a3" "$b3"
  fi
}
if ! version_gt "$new" "$old"; then
  echo "refusing to move $old to $new: the version only moves forward" >&2
  exit 1
fi
# The lock entries move with the workspace version, but they can lag
# it when a workspace bump lands beside a lockfile that has not moved
# yet. Synchronize each lock entry from its own current version; an
# entry already past the target would be a downgrade, so refuse
# before editing anything.
for surface in "Cargo.lock freshcrab:$locked_old" "Cargo.lock freshcrab-api:$api_locked_old" "Cargo.lock freshcrab-ui:$ui_locked_old"; do
  if version_gt "${surface##*:}" "$new"; then
    echo "refusing to downgrade ${surface%:*} from ${surface##*:} to $new" >&2
    exit 1
  fi
done

# Rewrite the one workspace version value, in whichever quote
# style it carries, leaving every other byte of the manifest
# alone. The candidate search is string- and comment-aware: a
# `version = "..."` line or a `[table]` line inside a multiline
# description string is string content, not a key or a header, so
# a valid [workspace.package] description cannot shadow or
# truncate the real line. Only a plain single-line string value
# under a plain [workspace.package] header is rewritten; a
# dotted, inline-table or multiline-string workspace version
# parses above but has no such line, so the rewrite refuses and
# the EXIT cleanup restores the tree rather than guessing.
rewrite_workspace_version() {
  python3 - "$old" "$new" <<'PYEOF'
import re
import sys
import tomllib

old, new = sys.argv[1], sys.argv[2]
with open("Cargo.toml", "rb") as fh:
    text = fh.read().decode("utf-8")

# Spans of strings and comments, plus bracket depth at every
# offset outside them. A candidate inside a span, or nested in an
# array or inline table, is not a table-level key.
spans = []
depth = [0] * (len(text) + 1)
i, level = 0, 0
while i < len(text):
    depth[i] = level
    ch = text[i]
    if ch == "#":
        end = text.find("\n", i)
        end = len(text) if end < 0 else end
        spans.append((i, end))
        i = end
        continue
    if text.startswith(('"""', "'''"), i):
        quote = text[i : i + 3]
        j = i + 3
        while j < len(text):
            if quote == '"""' and text[j] == "\\":
                j += 2
                continue
            if text.startswith(quote, j):
                j += 3
                break
            j += 1
        spans.append((i, j))
        i = j
        continue
    if ch in "\"'":
        j = i + 1
        while j < len(text) and text[j] != "\n":
            if ch == '"' and text[j] == "\\":
                j += 2
                continue
            if text[j] == ch:
                j += 1
                break
            j += 1
        spans.append((i, j))
        i = j
        continue
    if ch in "[{":
        level += 1
    elif ch in "]}":
        level -= 1
    i += 1
depth[len(text)] = level


def in_span(pos):
    # Strict at the start: a quoted key's own string span begins
    # at the candidate, which is not string content shadowing it.
    return any(start < pos < end for start, end in spans)


def unquote(part):
    part = part.strip()
    if part[:1] in "\"'":
        try:
            return tomllib.loads("key = " + part)["key"]
        except Exception:
            return None
    return part


# Table headers at bracket depth zero, outside strings/comments.
headers = []
for match in re.finditer(r"(?m)^[ \t]*(\[\[?)([^\]\n]*)\]\]?", text):
    if in_span(match.start()) or depth[match.start()] != 0:
        continue
    parts = []
    buf, quote = "", None
    for ch in match.group(2):
        if quote:
            buf += ch
            if ch == quote:
                quote = None
        elif ch in "\"'":
            quote = ch
            buf += ch
        elif ch == ".":
            parts.append(buf)
            buf = ""
        else:
            buf += ch
    parts.append(buf)
    headers.append(
        (match.start(), match.group(1) == "[", [unquote(p) for p in parts])
    )

candidates = []
pattern = re.compile(
    r"(?m)^[ \t]*(\"[^\"]*\"|'[^']*'|version)[ \t]*=[ \t]*"
    r"(\"" + re.escape(old) + r"\"|'" + re.escape(old) + r"')"
)
for match in pattern.finditer(text):
    if in_span(match.start()) or depth[match.start()] != 0:
        continue
    if unquote(match.group(1)) != "version":
        continue
    table = None
    for start, single, parts in headers:
        if start < match.start():
            table = (single, parts)
    if table != (True, ["workspace", "package"]):
        continue
    value = match.group(2)
    candidates.append((match.start(2) + 1, match.end(2) - 1))
if len(candidates) != 1:
    print(
        "no single plain [workspace.package] version line to rewrite "
        "in Cargo.toml (dotted, inline-table and multiline-string "
        "forms are not rewritten)",
        file=sys.stderr,
    )
    raise SystemExit(1)
start, end = candidates[0]
with open("Cargo.toml", "wb") as fh:
    fh.write((text[:start] + new + text[end:]).encode("utf-8"))
PYEOF
}
rewrite_workspace_version

# -p freshcrab -p freshcrab-api -p freshcrab-ui updates only the
# workspace crates'
# lock entries; dependencies stay put. Anything more (a newer cargo
# rewriting the lock format, say) is out of scope for a version bump.
cargo update -p freshcrab -p freshcrab-api -p freshcrab-ui --quiet
# Compare against HEAD, not the worktree: a staged pre-existing edit
# would otherwise evade the check. Each surface must move exactly its
# version line when it was not already at the target, and not at all
# when it was; anything more is out of scope for a bump.
diff_lines() {
  local lines
  lines=$(git diff HEAD --numstat -- "$1" | cut -f1-2)
  printf '%s' "${lines:-$(printf '0\t0')}"
}
expected_lock=0
[ "$locked_old" != "$new" ] && expected_lock=$((expected_lock + 1))
[ "$api_locked_old" != "$new" ] && expected_lock=$((expected_lock + 1))
[ "$ui_locked_old" != "$new" ] && expected_lock=$((expected_lock + 1))
toml_diff=$(diff_lines Cargo.toml)
api_toml_diff=$(diff_lines crates/freshcrab-api/Cargo.toml)
ui_toml_diff=$(diff_lines crates/freshcrab-ui/Cargo.toml)
lock_diff=$(diff_lines Cargo.lock)
# The member manifests carry no version copy, so they must not move
# at all; anything more is out of scope for a bump.
if [ "$toml_diff" != "$(printf '1\t1')" ] || [ "$api_toml_diff" != "$(printf '0\t0')" ] || [ "$ui_toml_diff" != "$(printf '0\t0')" ] || [ "$lock_diff" != "$(printf '%s\t%s' "$expected_lock" "$expected_lock")" ]; then
  echo "version surfaces changed beyond the version lines (Cargo.toml=$toml_diff crates/freshcrab-api/Cargo.toml=$api_toml_diff crates/freshcrab-ui/Cargo.toml=$ui_toml_diff Cargo.lock=$lock_diff):" >&2
  git diff HEAD -- Cargo.toml crates/freshcrab-api/Cargo.toml crates/freshcrab-ui/Cargo.toml Cargo.lock >&2
  exit 1
fi

# The man pages stamp the version in their `.TH` header, so they are
# a version surface too — regenerated, never edited: the generator is
# the single source of truth for their content (the assets-drift
# step in the test job fails if the committed pages differ from a
# fresh generation).
# Generate into a temp dir and copy only the pages over; the
# completions carry no version string and stay untouched. This runs
# after the manifest edits, so the generator builds against the new
# version.
gen_tmp=$(mktemp -d)
cargo run --locked --quiet --features gen --bin freshcrab-gen -- "$gen_tmp"
cp "$gen_tmp"/man/*.1 man/
# Prune pages the generator no longer produces, mirroring the
# generator pruning of stale pages: a removed command leaves no orphan
# page behind.
for page in man/*.1; do
  [ -f "$gen_tmp/man/$(basename "$page")" ] || rm -f "$page"
done

# Verify the workspace line carries the new version, every manifest
# still inherits it, and the lock entries moved with it. The man
# pages are covered by the stale-version grep below, not by this
# check.
manifest=$(workspace_version)
# Cargo rewrote the lock above; re-read its entries before verifying.
lock_entries=$(read_lock_entries)
locked=$(lock_version freshcrab)
api_locked=$(lock_version freshcrab-api)
ui_locked=$(lock_version freshcrab-ui)
if [ "$manifest" != "$new" ] || [ "$locked" != "$new" ] || [ "$api_locked" != "$new" ] || [ "$ui_locked" != "$new" ]; then
  echo "version mismatch after bump: Cargo.toml=$manifest Cargo.lock=$locked/$api_locked/$ui_locked (expected $new)" >&2
  exit 1
fi
for manifest_file in Cargo.toml crates/freshcrab-api/Cargo.toml crates/freshcrab-ui/Cargo.toml; do
  if ! inherits_workspace_version "$manifest_file"; then
    echo "$manifest_file does not inherit the workspace version after the bump" >&2
    exit 1
  fi
done
# Both checks below scan the same file set — tracked files plus
# untracked non-ignored ones (the regenerated man pages are the
# only untracked files a clean-tree bump creates, and they must be
# scanned too) — with backslash-newline continuations joined
# first, indentation included: a shell reference split across a
# continuation line executes as the joined reference, so the scan
# must see it joined. A symlinked surface is scanned through the
# link under its link path, a symlinked directory file by file
# the same way, so linking a source-tree file from the docs does
# not move its content off the surface. A binary hit cannot be
# exonerated by reading its line, so it fails closed with its own
# diagnostic.
# The scanner prints one hit path per line, binary hits as
# `Binary file <path> matches`; exit 0 is clean, 1 is a hit, and
# anything else is a scanner failure the caller refuses on.
#
# Source and test trees are the cargo layout: src/ and tests/ at
# any depth (worker/src included), benches/, examples/ and fuzz/
# at the root or under a crate, and any build.rs. An image-tag or
# version string there is a fixture, not a published surface.
scan_surfaces() { # stale OLD | tag
  python3 - "$@" <<'PYEOF'
import os
import re
import subprocess
import sys

mode = sys.argv[1]
if mode == "stale":
    # The old version must match as a whole token, not a
    # substring: a plain search also matches longer versions that
    # merely contain it (a 10.x release contains the 0.x string).
    # A dot only extends the token when a digit follows it, so a
    # stale copy at the end of a sentence still matches while a
    # longer version carrying it as a component does not. There
    # is no image-tag exception: the docs carry the placeholder
    # tag, so an exact reference to the old version on a release
    # surface is a stale copy like any other. That exception is
    # what let the docs pin lag two releases unnoticed.
    pattern = re.compile(
        rb"(?<![0-9])(?<![0-9]\.)"
        + re.escape(sys.argv[2].encode())
        + rb"(?![0-9]|\.[0-9])"
    )
else:
    # A concrete tag on any freshcrab-prefixed image name: a tag
    # carrying a digit anywhere in it, with or without a
    # separator before the digit (release9 and rc1 pin a build
    # like release-9 does), at any precision — vX and vX.Y pin a
    # release line just as surely as vX.Y.Z. The name carries the
    # repository separator spellings, dot and double separators
    # included, like the hyphenated ones. Floating tags name no
    # digit (latest, ci, main, stable, edge) and the placeholder
    # vX.Y.Z stay allowed. A digest pin (the OCI
    # sha256/sha384/sha512 set, any algorithm or hex case or
    # length) pins the exact image beside any tag or none,
    # floating and placeholder included. The tag must start with
    # a tag character, so volume lines (freshcrab-state:/var/...)
    # never match. A service host with a port is not an image
    # reference: the compose deployment names its upstreams that
    # way (a URL authority, a Caddy reverse_proxy target), and a
    # port is not a version copy. Only those two host contexts
    # are exempt; a bare numeric tag elsewhere still fails.
    pattern = re.compile(
        rb"freshcrab[a-z0-9]*(?:(?:\.|__?|-+)[a-z0-9]+)*"
        rb"(?::(?=[A-Za-z0-9_.-]*[0-9])[A-Za-z0-9_][A-Za-z0-9_.-]*"
        rb"|(?::[A-Za-z0-9_][A-Za-z0-9_.-]*)?"
        rb"@[Ss][Hh][Aa](?:256|384|512):[0-9a-fA-F]+)"
    )

RELEASE_DIRS = {"docs", "contrib", "completions", "man", "scripts"}
MARKDOWN_EXTS = {
    "md", "markdown", "mdx", "mdown", "mdwn", "mkd", "mkdn",
    "mkdown", "mdtxt", "mdtext", "mdc", "livemd", "ronn", "scd",
    "qmd", "rmd", "workbook",
}
# Plain-text, markup and shell doc files are release surfaces
# outside source, test and CI trees. Config and data files
# (YAML, JSON, TOML, Dockerfile, Containerfile) are not in this
# set: outside the release dirs their version strings are
# unrelated pins, and the image-tag check still covers a
# freshcrab reference written in one.
DOC_EXTS = {
    "txt", "rst", "adoc", "asciidoc", "org", "text", "html",
    "htm", "sh",
}
DOC_NAMES = {
    "changelog", "change-log", "change_log", "changes",
    "history", "news", "readme", "read-me", "read_me",
    "contributing", "install", "version", "notes", "todo",
    "authors", "notice", "release", "whatsnew", "whats-new",
    "whats_new",
}
DOC_SUFFIXES = MARKDOWN_EXTS | DOC_EXTS


def in_source_or_test(parts):
    # The release dirs are scanned whole: a nested src/, tests/ or
    # build.rs under one is a published surface, not a source or
    # test tree, so the exclusion never applies there.
    if parts[0] in RELEASE_DIRS:
        return False
    if parts[-1] == "build.rs":
        return True
    dirs = parts[:-1]
    if any(d in ("src", "tests") for d in dirs):
        return True
    if dirs and dirs[0] in ("benches", "examples", "fuzz"):
        return True
    return (
        len(dirs) >= 3
        and dirs[0] == "crates"
        and dirs[2] in ("benches", "examples", "fuzz")
    )


def stale_surface(path):
    parts = path.split("/")
    if parts[0] in RELEASE_DIRS:
        return True
    name = parts[-1].lower()
    ext = name.rsplit(".", 1)[-1] if "." in name[1:] else ""
    if ext in MARKDOWN_EXTS:
        return True
    # Changelog-style doc names anywhere, extensionless, with a
    # doc suffix (CHANGELOG.html, README.md.txt), or hyphenated
    # (release-notes). The suffix set is what keeps src/version.rs
    # and .github/workflows/release.yml out.
    stem = name
    while "." in stem[1:] and stem.rsplit(".", 1)[-1] in DOC_SUFFIXES:
        stem = stem.rsplit(".", 1)[0]
    if stem in DOC_NAMES or any(
        stem.startswith(doc + "-") or stem.startswith(doc + "_")
        for doc in DOC_NAMES
    ):
        return True
    if ext in DOC_EXTS:
        return parts[0] != ".github" and not in_source_or_test(parts)
    return False


listing = subprocess.run(
    ["git", "ls-files", "-z", "--cached", "--others",
     "--exclude-standard"],
    capture_output=True,
)
if listing.returncode != 0:
    sys.stderr.write(listing.stderr.decode(errors="replace"))
    raise SystemExit(2)


def expand(path):
    # A symlinked directory is listed as the link alone, so its
    # files are enumerated here under the link path. Only the
    # ancestor chain guards a link cycle: the same directory
    # reached through a second path is enumerated again under
    # that path, because surface classification reads the path —
    # an excluded spelling (src/...) visited first must not
    # dedup away a surface spelling (alias/...) of the same
    # files. Anything else is its own single entry.
    if not (os.path.islink(path) and os.path.isdir(path)):
        yield path, path
        return
    stack = [(path, path, ())]
    while stack:
        display, fs_path, ancestors = stack.pop()
        try:
            stat = os.stat(fs_path)
        except OSError:
            continue
        yield display, fs_path
        key = (stat.st_dev, stat.st_ino)
        if key in ancestors:
            continue
        try:
            names = sorted(os.listdir(fs_path))
        except OSError as exc:
            sys.stderr.write("%s: %s\n" % (fs_path, exc))
            raise SystemExit(2)
        for name in names:
            child = os.path.join(fs_path, name)
            if os.path.isdir(child):
                stack.append(
                    (display + "/" + name, child, ancestors + (key,))
                )
            else:
                yield display + "/" + name, child


def read_content(fs_path):
    # A symlink is scanned through the link: the target content
    # is what the link path publishes, and the link text itself
    # is scanned beside it. A broken link carries only its text.
    chunks = []
    if os.path.islink(fs_path):
        chunks.append(
            os.readlink(fs_path).encode(errors="surrogateescape")
        )
    if os.path.isfile(fs_path):
        try:
            with open(fs_path, "rb") as fh:
                chunks.append(fh.read())
        except FileNotFoundError:
            pass
        except OSError as exc:
            sys.stderr.write("%s: %s\n" % (fs_path, exc))
            raise SystemExit(2)
    return b"\n".join(chunks)


hits = []
for raw in listing.stdout.split(b"\0"):
    if not raw:
        continue
    path = raw.decode(errors="surrogateescape")
    for display, fs_path in expand(path):
        parts = display.split("/")
        if mode == "stale":
            if not stale_surface(display):
                continue
        elif in_source_or_test(parts):
            continue
        content = read_content(fs_path)
        joined = re.sub(rb"\\(?:\r\n|\n)[ \t]*", b"", content)
        if mode == "tag":
            # Port-scoped host exemption: a match is exempt only
            # when it is exactly name:port (digits, no digest, a
            # non-tag terminator) in a host context — a URL
            # authority (optional userinfo) or a Caddy
            # reverse_proxy target. A version tag or digest in
            # those contexts is still a pinned image copy.
            def exempt(match):
                port = re.fullmatch(
                    rb"freshcrab[a-z0-9]*(?:(?:\.|__?|-+)[a-z0-9]+)*:([0-9]+)",
                    match.group(),
                )
                if not port or int(port.group(1)) > 65535:
                    return False
                tail = joined[match.end():match.end() + 1]
                if tail and re.match(rb"[A-Za-z0-9_.@-]", tail):
                    return False
                before = joined[:match.start()]
                return bool(
                    re.search(rb"//(?:[^/\s@]+@)?$", before)
                    or re.search(
                        rb"(?:^|[^A-Za-z0-9_])reverse_proxy[ \t]+$",
                        before,
                    )
                )

            hit = any(
                not exempt(match) for match in pattern.finditer(joined)
            )
        else:
            hit = bool(pattern.search(joined))
        if hit:
            if b"\0" in content:
                hits.append("Binary file %s matches" % display)
            else:
                hits.append(display)
for hit in sorted(set(hits)):
    print(hit)
raise SystemExit(1 if hits else 0)
PYEOF
}

# Lock entries can start diverged from the workspace version, so
# there is no single old version: run the stale check for each
# distinct surface old, skipping a surface already at the target
# (its version is the new one, which the surfaces legitimately
# carry after the bump). The scope is the release-surface
# enumeration in scan_surfaces, deliberately not repo-wide:
# source, tests, CI configuration and config/data files carry
# unrelated version strings — a dependency pin, a fixture, an
# action version — that can equal this repo's version by
# coincidence, and grepping them would fail a bump on a string
# that is not a copy of this version at all. Cargo.toml and
# Cargo.lock are verified directly above, and their other version
# strings are dependency versions, so they are not grepped
# either. The man pages are in scope: regenerated above, they
# must not retain the old stamp.
check_stale_version() {
  local check_old="$1"
  stale_tmp=$(mktemp)
  stale_rc=0
  scan_surfaces stale "$check_old" >"$stale_tmp" || stale_rc=$?
  if [ "$stale_rc" -gt 1 ]; then
    echo "stale-version check failed (scanner exit $stale_rc)" >&2
    exit 1
  fi
  if [ -s "$stale_tmp" ]; then
    if grep -q '^Binary file .* matches$' "$stale_tmp"; then
      echo "old version $check_old still appears in a binary file:" >&2
      grep '^Binary file .* matches$' "$stale_tmp" >&2
      exit 1
    fi
    echo "old version $check_old still appears in:" >&2
    cat "$stale_tmp" >&2
    exit 1
  fi
  rm -f "$stale_tmp"
  stale_tmp=""
}
seen_olds=" "
for check_old in "$old" "$locked_old" "$api_locked_old" "$ui_locked_old"; do
  [ "$check_old" = "$new" ] && continue
  case "$seen_olds" in
    *" $check_old "*) continue ;;
  esac
  seen_olds="$seen_olds$check_old "
  check_stale_version "$check_old"
done

# The old-version check above cannot see a concrete image tag
# that lags further than the old version (the docs once pinned a
# tag two releases behind the tree, and no bump ever grepped for
# it), nor one that runs ahead of it. So refuse any concrete
# freshcrab image tag or digest pin outside source and test
# trees (the release dirs whole, nested src/, tests/ and build.rs
# included), where a pinned image reference would likewise be a
# copy of this repo's version: the placeholder `vX.Y.Z` is the
# only version form allowed, at any age, and a floating tag stays
# allowed only without a digest. The pattern names this repo's
# image, so unrelated versions in those files — action pins,
# tool pins — do not match it.
tag_tmp=$(mktemp)
tag_rc=0
scan_surfaces tag >"$tag_tmp" || tag_rc=$?
if [ "$tag_rc" -gt 1 ]; then
  echo "concrete image-tag check failed (scanner exit $tag_rc)" >&2
  exit 1
fi
if [ -s "$tag_tmp" ]; then
  if grep -q '^Binary file .* matches$' "$tag_tmp"; then
    echo "concrete freshcrab image tag still appears in a binary file:" >&2
    grep '^Binary file .* matches$' "$tag_tmp" >&2
    exit 1
  fi
  echo "concrete freshcrab image tag still appears in:" >&2
  cat "$tag_tmp" >&2
  exit 1
fi
rm -f "$tag_tmp"
tag_tmp=""
