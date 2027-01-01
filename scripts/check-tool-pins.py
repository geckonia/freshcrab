#!/usr/bin/env python3
"""Check Dockerfile worker-tool pins against their registries.

Exact version ARGs (crates.io/PyPI/npm), the compose example's
image pins (contrib/compose/.env.example), fixed-release base
digests, the ui-a11y gate's node image digest
(scripts/ui-a11y.sh, outside any FROM line) and the vendored
htmx release (crates/freshcrab-ui/assets, pinned by
HTMX_VERSION in webui.rs) must match
registry/upstream latest; the rolling Tumbleweed base must
carry no digest. A digest pin anywhere else in the tree, in
@sha256: form or as a bare sha256:<digest> that could be
interpolated into an image reference --
nested or extensionless scripts, workflow YAML container:/
docker:// references, compose or quadlet units, production
source, docs -- has no registry check here and fails closed;
the only exclusions are test fixtures (test-named files and
test/fixture directories, whose digests are synthetic) and
generated/vendor trees (.git, target, node_modules,
__pycache__, .venv, the ui-a11y dump). Dependabot cannot see
the ARGs or the env-example pins, so this is their freshness
signal. A pin ahead of its registry also fails check
mode. Pin names and value spellings are validated fail-closed:
a near-miss name or a non-canonical value spelling (missing or
extra prefix/suffix, leading zeros) names a different tag than
the version it compares against, so it fails instead of passing
as checked.

`--fix` rewrites pins behind their registry to latest, printing
one `bumped:` line per change; ahead pins are skipped, never
downgraded. Hard failures (registry lookup, unparsable
ARG/FROM/image line, unorderable version) exit non-zero and
write nothing.

Run from the repository root: python3 scripts/check-tool-pins.py [--fix]
"""

import hashlib
import json
import os
import re
import stat
import sys
import tomllib
import urllib.request
from pathlib import Path

DOCKERFILE = Path(__file__).resolve().parent.parent / "Dockerfile"
USER_AGENT = "freshcrab-tool-pin-check"


def fetch_json(url):
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(request, timeout=30) as response:
        return json.load(response)


def crates_latest(crate):
    data = fetch_json(f"https://crates.io/api/v1/crates/{crate}")
    return data["crate"]["max_stable_version"]


def pypi_latest(package):
    data = fetch_json(f"https://pypi.org/pypi/{package}/json")
    return data["info"]["version"]


def npm_latest(package):
    encoded = package.replace("/", "%2f")
    data = fetch_json(f"https://registry.npmjs.org/{encoded}")
    return data["dist-tags"]["latest"]


def docker_hub_tag_latest(image, suffix):
    # Docker Hub tags for an image: the newest plain
    # X.Y.Z<suffix> release tag (builder/rolling tags excluded).
    # Tag counts exceed one page, so follow `next` (bounded,
    # same host) instead of trusting page one to hold the
    # newest release.
    url = (
        f"https://hub.docker.com/v2/repositories/{image}/tags"
        f"?page_size=100&name={suffix.lstrip('-')}"
    )
    versions = []
    for _ in range(10):
        data = fetch_json(url)
        for tag in data.get("results", []):
            match = re.fullmatch(rf"(\d+\.\d+\.\d+){re.escape(suffix)}", tag.get("name", ""))
            if match:
                versions.append(match.group(1))
        url = data.get("next")
        if not url:
            break
        if not url.startswith("https://hub.docker.com/"):
            raise ValueError(f"unexpected Docker Hub next page: {url!r}")
    else:
        raise ValueError(f"{image} tag pagination did not terminate")
    if not versions:
        raise ValueError(f"no X.Y.Z{suffix} {image} tag in Docker Hub response")
    return max(versions, key=version_key)


def base_digest_latest(image, tag):
    # image is a registry host plus repository, e.g.
    # registry.opensuse.org/opensuse/tumbleweed or
    # docker.io/library/debian. Docker Hub needs a pull token.
    host, _, repo = image.partition("/")
    headers = {
        "User-Agent": USER_AGENT,
        "Accept": "application/vnd.docker.distribution.manifest.list.v2+json,"
        " application/vnd.oci.image.index.v1+json",
    }
    registry = host
    if host == "docker.io":
        registry = "registry-1.docker.io"
        token = fetch_json(
            "https://auth.docker.io/token?service=registry.docker.io"
            f"&scope=repository:{repo}:pull"
        )["token"]
        headers["Authorization"] = f"Bearer {token}"
    request = urllib.request.Request(
        f"https://{registry}/v2/{repo}/manifests/{tag}",
        method="HEAD",
        headers=headers,
    )
    with urllib.request.urlopen(request, timeout=30) as response:
        return response.headers["Docker-Content-Digest"]


def version_key(version):
    """Orderable key for a dotted-numeric version, else None.

    Every pinned tool publishes plain dotted-numeric releases
    (crates.io max_stable, PyPI, npm latest). Anything else
    (pre-release suffixes, epochs, local versions) returns None so
    the caller fails closed instead of guessing an order.
    """
    # Component length is bounded too: an absurd digit count from a
    # registry is a malformed version, not a number to convert
    # (and int() itself refuses very long digit strings).
    if not re.fullmatch(r"\d{1,18}(?:\.\d{1,18})*", version):
        return None
    return tuple(int(part) for part in version.split("."))


def pin_action(pinned, current):
    """Classify a pin against its registry latest.

    Returns "ok" (spelled exactly as the registry spells
    it), "spelling" (orders equal at a different width,
    e.g. 2.0 against 2.0.0: a different release name, not
    a bump or a downgrade), "bump" (behind), "ahead"
    (newer than the registry latest), or "unknown"
    (unorderable shape). Callers report "spelling"
    separately; it is never "ok".
    """
    if pinned == current:
        return "ok"
    pinned_key, current_key = version_key(pinned), version_key(current)
    if pinned_key is None or current_key is None:
        return "unknown"
    width = max(len(pinned_key), len(current_key))
    pinned_key += (0,) * (width - len(pinned_key))
    current_key += (0,) * (width - len(current_key))
    if pinned_key == current_key:
        return "spelling"
    return "bump" if pinned_key < current_key else "ahead"


def canonical_version(version):
    """True for a plain dotted-numeric version spelled canonically.

    Leading zeros (``0.09.0``) order equal to the registry
    version but name a different image tag, so they are not a
    canonical spelling.
    """
    return bool(
        re.fullmatch(r"(0|[1-9]\d{0,17})(?:\.(0|[1-9]\d{0,17}))*", version)
    )


def edit_distance(a, b):
    """Levenshtein distance between two short pin names."""
    row = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        prev, row[0] = row[0], i
        for j, cb in enumerate(b, 1):
            prev, row[j] = row[j], min(
                row[j] + 1, row[j - 1] + 1, prev + (ca != cb)
            )
    return row[-1]


def near_miss_pin(name, checked):
    """True when `name` looks like a misspelling of a checked pin.

    Any unchecked name carrying VERSION (plural, lowercase,
    hyphenated) or within edit distance two of a checked pin
    (transposed/typo'd suffix) is a dead line an operator can
    edit believing it bumped the pin; it must fail closed
    rather than escape the check.
    """
    if name in checked:
        return False
    upper = name.upper()
    return "VERSION" in upper or any(
        edit_distance(upper, pin) <= 2 for pin in checked
    )


def rewrite_env(text, var, new_value):
    """Rewrite the anchored `<var>=...` line in the env example."""
    pattern = re.compile(rf"(?m)^({re.escape(var)}=)\S+(\s*(?:#.*)?)$")
    return pattern.subn(rf"\g<1>{new_value}\g<2>", text)


def rewrite_arg(text, arg, new_value):
    """Rewrite the anchored `ARG <arg>=...` line; return (text, count)."""
    pattern = re.compile(rf"(?im)^(\s*ARG\s+{re.escape(arg)}\s*=\s*)\S+(\s*)$")
    return pattern.subn(rf"\g<1>{new_value}\g<2>", text)


def rewrite_digest(text, image, tag, old_digest, new_digest):
    """Rewrite one base digest in FROM lines; return (text, count)."""
    pattern = re.compile(
        rf"(?im)^(\s*FROM\s+{re.escape(image)}:{re.escape(tag)}@)"
        rf"{re.escape(old_digest)}(?=\s|$)"
    )
    return pattern.subn(rf"\g<1>{new_digest}", text)


def digest_pins(text):
    """Digest pins in `text`, full-line comments excluded.

    A comment naming a digest pins nothing; a digest in code
    (assignment, argument, string, YAML value) is a pin
    whether or not this script checks it. The bare spelling
    without `@` counts too: ``digest="sha256:<digest>"``
    interpolated into an image reference is the same pin
    with the `@` spelled elsewhere.
    """
    code = "\n".join(
        line
        for line in text.splitlines()
        if not line.lstrip().startswith(("#", "//"))
    )
    return re.findall(
        r"@?sha(?:256:[0-9a-f]{64}|512:[0-9a-f]{128})\b", code
    )


# Every direct assignment form for the shell variable
# `image`: plain/append/subscript/array assignment anywhere
# on a line (chained, conditional, env-prefix, subshell),
# declare/typeset/local/readonly/export naming it,
# for/select naming it (a line continuation between the
# keyword and the name counts), parameter-expansion
# assignment,
# arithmetic ++/-- and fd allocation.
# The name-taking and indirection constructs that could
# reach `image` without naming it are banned anywhere in
# the script, in any command position (brace group, else
# or case arm, behind builtin/command, quoted) and with
# any argument, quoted or dynamic: source and the `.`
# command, eval, printf -v, read/mapfile/readarray/
# getopts/unset, and declare/typeset/local/readonly/
# export with a nameref (-n) flag or a dynamic "$name"
# argument. The script needs none of them, so no position
# or quoting spelling is judged: the construct word alone
# counts. A hyphenated or dotted word (read-only,
# source.sh) is not the construct, and a standalone `.`
# is the source command only as its own token -- directly
# after a case arm's `)` counts (`x). ./lib.sh`,
# `x)"." ./lib.sh`) -- never a glob, path or decimal
# point. The backslash-escaped spelling counts like
# `\source` and `\eval` (`\. ./lib.sh`).
# Full-line comments are excluded; a form named in a string
# or inline comment counts, fail-closed. Comparisons and
# expansions (`"$image" = x`, `[[ $image == x ]]`), a
# --image flag and longer names (ximage) are not
# assignments and do not count.
_IMAGE_ASSIGNMENT_PATTERNS = (
    r"(?<![\w$./:-])image(?:\[[^\]]*\])?[ \t]*\+?=(?!=)",
    r"\$\{[ \t]*image(?:\[[^\]]*\])?[ \t]*[:+]?=",
    r"\b(?:declare|typeset|local|readonly|export)(?![-\w])"
    r"(?:[^;|&\n]|\\\n)*(?:\bimage\b|[ \t][-+][A-Za-z]*n[A-Za-z]*\b"
    r"|[ \t][\"']*\$)",
    r"\bprintf(?![-\w])(?:[^;|&\n]|\\\n)*[ \t][\"']?-v"
    r"(?:[\"']|[A-Za-z_$]|[ \t\n]|$)",
    r"\b(?:read|mapfile|readarray|getopts|unset)(?![-./\w])",
    r"\b(?:for|select)(?:[ \t]|\\\n)+image\b",
    r"(?<![\w$])image[ \t]*(?:\+\+|--)",
    r"(?:\(\(|\blet\b)[^;|&\n]*(?:\+\+|--)[ \t]*image\b",
    r"\{[ \t]*image[ \t]*\}[<>]",
    r"\b(?:eval|source)(?![-./\w])",
    r"(?<![^\s;|&({!)\\])[\"']?\.[\"']?(?=[\s;|&)}]|$)",
)


def image_assignments(text):
    """One line per assignment to `image` in a shell script.

    Banned name-taking/indirection constructs (see the
    patterns above) count as assignments: each could set
    `image` without naming it. Overlapping forms on one
    assignment (``declare -r image=...`` matches two
    patterns) count once.
    """
    code = "\n".join(
        line for line in text.splitlines() if not line.lstrip().startswith("#")
    )
    spans = []
    for pattern in _IMAGE_ASSIGNMENT_PATTERNS:
        spans.extend(match.span() for match in re.finditer(pattern, code))
    lines = []
    covered_until = -1
    for start, end in sorted(spans):
        if start < covered_until:
            continue
        covered_until = end
        line_start = code.rfind("\n", 0, start) + 1
        line_end = code.find("\n", start)
        lines.append(code[line_start : line_end if line_end >= 0 else len(code)])
    return lines


_GENERATED_DIRS = {".git", "target", "node_modules", "__pycache__", ".venv"}


def _is_test_home(relative):
    """A test fixture home: synthetic digests, not pins."""
    if any(
        part in ("test", "tests", "fixture", "fixtures")
        for part in relative.parts[:-1]
    ):
        return True
    return bool(re.search(r"(?:^|[-_])tests?(?:[-_.]|$)", relative.name))


def unchecked_digest_files(root, checked):
    """(relative path, digest) pins with no registry check.

    Every file under `root` is scanned -- scripts at any
    depth and extension, workflow YAML, compose/quadlet
    units, source, docs -- except the `checked` pin files
    (judged against their FROM/image lines by the caller),
    test fixture homes and generated/vendor trees. An
    unreadable file is a failure, never a silent skip:
    yields (relative path, None, error) for it.
    """
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(
            name
            for name in dirnames
            if name not in _GENERATED_DIRS
            and not name.startswith(".ui-a11y-dump.")
        )
        # A symlinked directory is not descended by os.walk;
        # name it instead of silently skipping its contents.
        for name in list(dirnames):
            if (Path(dirpath) / name).is_symlink():
                dirnames.remove(name)
                yield (
                    (Path(dirpath) / name).relative_to(root),
                    None,
                    OSError("symlinked directory not scanned"),
                )
        for name in sorted(filenames):
            path = Path(dirpath) / name
            relative = path.relative_to(root)
            if relative.as_posix() in checked or _is_test_home(relative):
                continue
            if not path.is_file():
                yield relative, None, OSError("not a regular file")
                continue
            try:
                text = path.read_text(errors="replace")
            except OSError as error:
                yield relative, None, error
                continue
            for digest in digest_pins(text):
                yield relative, digest, None


def rewrite_script_image_digest(text, image, tag, old_digest, new_digest):
    """Rewrite the ui-a11y `image="..."` digest; return (text, count)."""
    pattern = re.compile(
        rf'(?m)^([ \t]*image="{re.escape(image)}:{re.escape(tag)}@)'
        rf'{re.escape(old_digest)}(?=")'
    )
    return pattern.subn(rf"\g<1>{new_digest}", text)


def htmx_content_ok(label, pinned, vendored, webui_text, failures):
    """The vendored bytes are the pinned release: the file
    hashes to the HTMX_SHA256 pin beside HTMX_VERSION and
    names the version inside itself, so a renamed old
    release or substituted content cannot pass under the
    new version label and its immutable cache URL."""
    pins = re.findall(
        r'(?m)^pub const HTMX_SHA256: &str =\s*\n?\s*"([0-9a-f]{64})";$',
        webui_text,
    )
    if len(pins) != 1:
        failures.append(
            f"{label}: expected exactly one HTMX_SHA256 pin"
            f" in webui.rs, found {len(pins)}"
        )
        return False
    try:
        content = vendored.read_bytes()
    except OSError as error:
        failures.append(f"{label}: cannot read {vendored.name}: {error}")
        return False
    digest = hashlib.sha256(content).hexdigest()
    if digest != pins[0]:
        failures.append(
            f"{label}: vendored {vendored.name} hashes to"
            f" {digest}, not the HTMX_SHA256 pin {pins[0]};"
            " vendor the pinned release or update the pin"
            " in the same reviewed change"
        )
        return False
    if f'version:"{pinned}"'.encode() not in content:
        failures.append(
            f"{label}: vendored {vendored.name} does not name"
            f' version:"{pinned}" inside the file; the bytes'
            " are not the pinned release"
        )
        return False
    return True


def geectl_series_skew(pinned, cargo_text):
    """Failure text when the worker-image geectl pin and
    the daemon's Cargo.toml geectl requirement sit in
    different Cargo caret series, else None.

    Registry freshness alone misses the skew window: a
    dependency series bump lands in Cargo.toml before
    the pin-bump automation moves the image pin, and
    worker-side grammar judgements then run a series
    behind the daemon gate. Same-series patch lag is
    the freshness check's job, not this one's. An
    unreadable requirement fails closed.
    """
    try:
        manifest = tomllib.loads(cargo_text)
        requirement = manifest["dependencies"]["geectl"]
        if isinstance(requirement, dict):
            requirement = requirement["version"]
    except Exception as error:
        return f"geectl series skew: cannot read Cargo.toml geectl requirement: {error}"
    def series(version):
        match = re.fullmatch(r"(\d+)\.(\d+)(?:\.\d+)?", str(version).strip())
        if match is None:
            return None
        major, minor = (int(part) for part in match.groups())
        # Cargo caret: at or above 1.0 the major series
        # is locked (a 1.2 requirement admits 1.3); for
        # 0.x the minor series is locked (0.5 admits no
        # 0.6).
        return (str(major),) if major >= 1 else (str(major), str(minor))
    pinned_series = series(pinned)
    required_series = series(requirement)
    if pinned_series is None or required_series is None:
        return (
            f"geectl series skew: cannot order pin {pinned!r} against"
            f" Cargo.toml requirement {requirement!r}"
        )
    if pinned_series != required_series:
        return (
            f"geectl series skew: Dockerfile GEECTL_VERSION={pinned} is"
            f" series {'.'.join(pinned_series)} but Cargo.toml requires"
            f" geectl {requirement} (series {'.'.join(required_series)});"
            " bump the image pin to the daemon series"
        )
    return None


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if argv not in ([], ["--fix"]):
        print("usage: check-tool-pins.py [--fix]", file=sys.stderr)
        return 2
    fix = argv == ["--fix"]
    text = DOCKERFILE.read_text()
    quadlet = DOCKERFILE.parent / "contrib/quadlet/Containerfile"
    quadlet_text = quadlet.read_text()
    compose_env = DOCKERFILE.parent / "contrib/compose/.env.example"
    compose_text = compose_env.read_text()
    ui_a11y = DOCKERFILE.parent / "scripts/ui-a11y.sh"
    try:
        ui_a11y_text = ui_a11y.read_text()
        ui_a11y_error = None
    except OSError as error:
        ui_a11y_text = ""
        ui_a11y_error = error
    compose_pin_list = re.findall(
        r"(?m)^([A-Z][A-Z0-9_]*_VERSION)=(\S+)(?:\s+#.*)?\s*$", compose_text
    )
    compose_pins = dict(compose_pin_list)
    # Every assignment-shaped *_VERSION line must be one of the
    # canonical pins above: a spaced/exported/indented spelling
    # or a duplicate line would otherwise escape the check (or
    # hide behind the last duplicate) while compose still reads
    # it. Counted per variable, judged where failures collect.
    compose_assignments = re.findall(
        r"(?mi)^[ \t]*(?:export[ \t]+)?([A-Za-z_][A-Za-z0-9_.-]*)"
        r"[ \t]*=.*$",
        compose_text,
    )
    # (var, label, latest, pinned->bare, bare->pinned): the env
    # example spells freshcrab with a v prefix and caddy with an
    # -alpine suffix; registries report the bare version.
    compose_checks = [
        (
            "FRESHCRAB_VERSION",
            "freshcrab compose image (crates.io)",
            lambda: crates_latest("freshcrab"),
            lambda v: v.removeprefix("v"),
            lambda v: f"v{v}",
        ),
        (
            "BUGWARDEN_VERSION",
            "bugwarden compose image (crates.io)",
            lambda: crates_latest("bugwarden"),
            lambda v: v.removeprefix("v"),
            lambda v: v,
        ),
        (
            "RUPROGRESS_VERSION",
            "ruprogress-mcp compose image (crates.io)",
            lambda: crates_latest("ruprogress-mcp"),
            lambda v: v.removeprefix("v"),
            lambda v: v,
        ),
        (
            "CADDY_VERSION",
            "caddy compose image (Docker Hub)",
            lambda: docker_hub_tag_latest("library/caddy", "-alpine"),
            lambda v: v.removesuffix("-alpine"),
            lambda v: f"{v}-alpine",
        ),
    ]
    arg_re = r"(?im)^\s*ARG\s+([A-Za-z0-9_]+_VERSION)\s*=\s*(\S+)\s*$"
    pins = dict(re.findall(arg_re, text))
    quadlet_pins = dict(re.findall(arg_re, quadlet_text))
    checks = [
        ("GEECTL_VERSION", "geectl (crates.io)", lambda: crates_latest("geectl")),
        ("RPMCRAB_VERSION", "rpmcrab (crates.io)", lambda: crates_latest("rpmcrab")),
        ("SPEC_CLEANER_VERSION", "spec-cleaner (PyPI)", lambda: pypi_latest("spec-cleaner")),
        (
            "OPEN_CODE_REVIEW_VERSION",
            "open-code-review (npm @alibaba-group/open-code-review)",
            lambda: npm_latest("@alibaba-group/open-code-review"),
        ),
    ]
    failures = []
    bumps = []  # (label, old, new) for the bump PR body
    if ui_a11y_error is not None:
        failures.append(
            f"ui-a11y node image: cannot read scripts/ui-a11y.sh: {ui_a11y_error}"
        )
    checked = {arg for arg, _, _ in checks}
    for path, text_ in ((DOCKERFILE, text), (quadlet, quadlet_text)):
        for line in text_.splitlines():
            if re.match(r"(?i)\s*ARG\s+[A-Za-z0-9_]+_VERSION\b", line) and not re.fullmatch(
                r"(?i)\s*ARG\s+[A-Za-z0-9_]+_VERSION(\s*=\s*\S+)?\s*", line
            ):
                failures.append(
                    f"{path.name}: unparsable *_VERSION ARG (pin unchecked): {line.strip()}"
                )
            arg_name = re.match(r"(?i)\s*ARG\s+([A-Za-z0-9_.-]+)", line)
            if (
                arg_name
                and near_miss_pin(arg_name.group(1), checked)
                and not re.fullmatch(
                    r"[A-Z][A-Z0-9_]*_VERSION", arg_name.group(1)
                )
            ):
                failures.append(
                    f"{path.name}: ARG {arg_name.group(1)} looks like a"
                    " misspelled tool pin; rename it to the checked pin"
                    " or remove it"
                )
    for arg in sorted(set(pins) - checked):
        failures.append(f"ARG {arg} has no registry check in this script; add one")
    for arg in sorted(quadlet_pins):
        if arg not in checked:
            failures.append(
                f"quadlet ARG {arg} has no registry check in this script; add one"
            )
    # The geectl image pin must sit in the daemon
    # library's series even before registry-latest moves.
    # Judged after the pin loop, against the effective
    # pins (below).
    cargo_path = DOCKERFILE.parent / "Cargo.toml"
    try:
        cargo_text = cargo_path.read_text()
        cargo_error = None
    except OSError as error:
        cargo_text = None
        cargo_error = error
    rewritten_pins = {}
    for arg, label, latest in checks:
        pinned = pins.get(arg)
        if pinned is None:
            failures.append(f"{label}: ARG {arg} missing from Dockerfile")
            continue
        if not canonical_version(pinned):
            failures.append(
                f"{label}: ARG {arg}={pinned} is not a canonical"
                " version spelling; spell it as the registry does"
            )
            continue
        try:
            current = latest()
        except Exception as error:  # network/registry failure: report, keep checking
            failures.append(f"{label}: registry lookup failed: {error}")
            continue
        if not isinstance(current, str) or not current:
            failures.append(
                f"{label}: registry returned no latest version ({current!r})"
            )
            continue
        if not canonical_version(current):
            failures.append(
                f"{label}: registry latest {current!r} is not a"
                " canonical version spelling; refusing to pin it"
            )
            continue
        action = pin_action(pinned, current)
        if action == "spelling":
            # Width-equal (0.4.2.0 vs 0.4.2) orders equal but
            # names a different release than the registry latest.
            failures.append(
                f"{label}: ARG {arg}={pinned} orders equal to"
                f" registry latest {current} but is not spelled"
                " as it; spell the pin exactly as the registry does"
            )
            continue
        if action == "ok":
            print(f"ok: {label} pinned {pinned}, registry latest {current}")
        elif action == "ahead":
            # Ahead pin: check fails, --fix skips (never downgrade).
            print(
                f"ahead: {label} pinned {pinned}, registry latest {current}"
                " (declared, awaiting publication)"
            )
            if not fix:
                failures.append(
                    f"{label}: pinned {pinned} != registry latest {current};"
                    " bump the pin in a PR or publish the declared version"
                )
        elif action == "unknown":
            print(f"STALE: {label} pinned {pinned}, registry latest {current}")
            failures.append(
                f"{label}: cannot order pinned {pinned} against registry"
                f" latest {current}; bump the pin manually"
            )
        elif fix:
            text, count = rewrite_arg(text, arg, current)
            if count != 1:
                failures.append(
                    f"{label}: expected one ARG {arg} line in Dockerfile,"
                    f" rewrote {count}"
                )
                continue
            if arg in quadlet_pins:
                quadlet_text, count = rewrite_arg(quadlet_text, arg, current)
                if count != 1:
                    failures.append(
                        f"{label}: expected one ARG {arg} line in quadlet"
                        f" Containerfile, rewrote {count}"
                    )
                    continue
            bumps.append((label, pinned, current))
            rewritten_pins[arg] = current
        else:
            print(f"STALE: {label} pinned {pinned}, registry latest {current}")
            failures.append(
                f"{label}: pinned {pinned} != registry latest {current};"
                " bump the pin in a PR or publish the declared version"
            )

    # Consistency checks judge the effective pins: in
    # --fix mode a bump rewrites the Dockerfile pin (and
    # the quadlet pin, where present) to the registry
    # latest, so a pre-fix series skew or quadlet
    # divergence the rewrite resolves must not block the
    # write it is repaired by. One the rewrite does not
    # resolve still fails here, and no partial bump
    # reaches disk.
    for arg, value in sorted(quadlet_pins.items()):
        if arg not in checked:
            continue
        effective_quadlet = rewritten_pins.get(arg, value)
        effective_pin = rewritten_pins.get(arg, pins.get(arg))
        if effective_quadlet != effective_pin:
            failures.append(
                f"quadlet ARG {arg}={effective_quadlet} diverges from"
                f" Dockerfile pin {effective_pin}"
            )
    if cargo_error is not None:
        failures.append(
            f"geectl series skew: cannot read Cargo.toml: {cargo_error}"
        )
    else:
        skew = geectl_series_skew(
            rewritten_pins.get("GEECTL_VERSION", pins.get("GEECTL_VERSION", "")),
            cargo_text,
        )
        if skew is not None:
            failures.append(skew)

    compose_checked = {var for var, _, _, _, _ in compose_checks}
    for var in sorted(set(compose_assignments)):
        if var not in compose_checked and not re.fullmatch(
            r"[A-Z][A-Z0-9_]*_VERSION", var
        ):
            continue  # non-pin assignment; near-miss judged below
        assigned = compose_assignments.count(var)
        canonical = sum(1 for name, _ in compose_pin_list if name == var)
        if assigned != 1 or canonical != 1:
            failures.append(
                f"compose {var}: expected exactly one canonical"
                f" {var}=<version> line in .env.example, found"
                f" {assigned} assignment(s), {canonical} canonical"
            )
    for var in sorted(set(compose_pins) - compose_checked):
        failures.append(
            f"compose {var} has no registry check in this script; add one"
        )
    for var in sorted(set(compose_assignments)):
        if near_miss_pin(var, compose_checked) and not re.fullmatch(
            r"[A-Z][A-Z0-9_]*_VERSION", var
        ):
            failures.append(
                f"compose {var} looks like a misspelled tool pin;"
                " rename it to the checked pin or remove it"
            )
    for var, label, latest, bare, spelled in compose_checks:
        pinned = compose_pins.get(var)
        if pinned is None:
            failures.append(f"{label}: {var} missing from compose .env.example")
            continue
        if pinned != spelled(bare(pinned)) or not canonical_version(
            bare(pinned)
        ):
            failures.append(
                f"{label}: {var}={pinned} is not the canonical"
                f" spelling ({spelled('<version>')}); it names a"
                " different image tag than the version it"
                " compares against"
            )
            continue
        try:
            current = latest()
        except Exception as error:
            failures.append(f"{label}: registry lookup failed: {error}")
            continue
        if not isinstance(current, str) or not current:
            failures.append(
                f"{label}: registry returned no latest version ({current!r})"
            )
            continue
        if not canonical_version(current):
            failures.append(
                f"{label}: registry latest {current!r} is not a"
                " canonical version spelling; refusing to pin it"
            )
            continue
        action = pin_action(bare(pinned), current)
        if action == "spelling":
            failures.append(
                f"{label}: {var}={pinned} orders equal to registry"
                f" latest {current} but is not spelled as it;"
                f" spell the pin {spelled(current)}"
            )
            continue
        if action == "ok":
            print(f"ok: {label} pinned {pinned}, registry latest {current}")
        elif action == "ahead":
            print(
                f"ahead: {label} pinned {pinned}, registry latest {current}"
                " (declared, awaiting publication)"
            )
            if not fix:
                failures.append(
                    f"{label}: pinned {pinned} != registry latest {current};"
                    " bump the pin in a PR or publish the declared version"
                )
        elif action == "unknown":
            print(f"STALE: {label} pinned {pinned}, registry latest {current}")
            failures.append(
                f"{label}: cannot order pinned {pinned} against registry"
                f" latest {current}; bump the pin manually"
            )
        elif fix:
            compose_text, count = rewrite_env(compose_text, var, spelled(current))
            if count != 1:
                failures.append(
                    f"{label}: expected one {var} line in compose"
                    f" .env.example, rewrote {count}"
                )
                continue
            bumps.append((label, pinned, spelled(current)))
        else:
            print(f"STALE: {label} pinned {pinned}, registry latest {current}")
            failures.append(
                f"{label}: pinned {pinned} != registry latest {current};"
                " bump the pin in a PR or publish the declared version"
            )

    # The vendored htmx file is a pin Dependabot cannot see:
    # HTMX_VERSION, the vendored filename, the include path
    # and the licence beside it must agree, the vendored
    # bytes must hash to HTMX_SHA256 and name the version
    # inside the file, and the version must match the npm
    # `latest` tag. --fix never rewrites it: the file and
    # the version move together in one reviewed vendoring
    # change, so a stale pin fails in both modes naming
    # that step.
    htmx_label = "htmx (npm htmx.org, vendored)"
    webui_path = DOCKERFILE.parent / "crates/freshcrab-ui/src/webui.rs"
    assets_dir = DOCKERFILE.parent / "crates/freshcrab-ui/assets"
    try:
        webui_text = webui_path.read_text()
    except OSError as error:
        # The read failure is the failure: parsing the
        # empty fallback would add a misleading missing-pin
        # error beside it.
        failures.append(f"{htmx_label}: cannot read webui.rs: {error}")
        webui_text = None
    htmx_pins = (
        re.findall(
            r'(?m)^pub const HTMX_VERSION: &str = "([^"]+)";$', webui_text
        )
        if webui_text is not None
        else None
    )
    if htmx_pins is None:
        pass  # the read failure above already names it
    elif len(htmx_pins) != 1:
        failures.append(
            f"{htmx_label}: expected exactly one HTMX_VERSION pin"
            f" in webui.rs, found {len(htmx_pins)}"
        )
    else:
        pinned = htmx_pins[0]
        vendored = assets_dir / f"htmx-{pinned}.min.js"
        licence = assets_dir / "htmx-LICENSE"
        if not canonical_version(pinned):
            failures.append(
                f"{htmx_label}: HTMX_VERSION={pinned} is not a"
                " canonical version spelling"
            )
        elif not vendored.is_file() or vendored.stat().st_size == 0:
            failures.append(
                f"{htmx_label}: vendored file {vendored.name} missing"
                " or empty beside the pin"
            )
        elif f'include_str!("../assets/htmx-{pinned}.min.js")' not in webui_text:
            failures.append(
                f"{htmx_label}: webui.rs does not include the"
                f" vendored htmx-{pinned}.min.js the pin names"
            )
        elif not licence.is_file() or licence.stat().st_size == 0:
            failures.append(
                f"{htmx_label}: htmx-LICENSE missing or empty"
                " beside the vendored file"
            )
        elif not htmx_content_ok(htmx_label, pinned, vendored, webui_text, failures):
            pass  # the content failure is already named
        else:
            try:
                current = npm_latest("htmx.org")
            except Exception as error:
                failures.append(f"{htmx_label}: registry lookup failed: {error}")
            else:
                # Every successful lookup is validated,
                # including a null latest: only the
                # exception path is a lookup failure.
                if not isinstance(current, str) or not canonical_version(current):
                    failures.append(
                        f"{htmx_label}: registry latest {current!r} is not"
                        " a canonical version spelling; refusing to pin it"
                    )
                elif pinned == current:
                    print(
                        f"ok: {htmx_label} pinned {pinned},"
                        f" registry latest {current}"
                    )
                elif pin_action(pinned, current) == "spelling":
                    # Width-equal (2.0 against 2.0.0) orders
                    # equal but names a different release:
                    # report the spelling, never vendor a
                    # supposedly new release.
                    print(
                        f"STALE: {htmx_label} pinned {pinned},"
                        f" registry latest {current}"
                    )
                    failures.append(
                        f"{htmx_label}: pinned {pinned} orders equal"
                        f" to registry latest {current} but is not"
                        " spelled as it; spell the pin exactly as"
                        " the registry does (file, licence,"
                        " HTMX_VERSION together)"
                    )
                elif pin_action(pinned, current) == "ahead":
                    # Ahead of the registry: never suggest
                    # vendoring the older release (a
                    # downgrade); the mismatch stays visible
                    # until the registry catches up.
                    print(
                        f"ahead: {htmx_label} pinned {pinned},"
                        f" registry latest {current}"
                        " (vendored ahead of the registry)"
                    )
                    failures.append(
                        f"{htmx_label}: pinned {pinned} is ahead of"
                        f" registry latest {current}; publish or"
                        " wait for the registry, never vendor the"
                        " older release"
                    )
                else:
                    print(
                        f"STALE: {htmx_label} pinned {pinned},"
                        f" registry latest {current}"
                    )
                    failures.append(
                        f"{htmx_label}: pinned {pinned} != registry"
                        f" latest {current}; vendor the new release"
                        " (file, licence, HTMX_VERSION together)"
                        " in a PR"
                    )

    # Rolling bases float on their tag; fixed-release bases must
    # carry a digest pin.
    def is_rolling(image):
        return image.lower().endswith("opensuse/tumbleweed")

    containerfiles = [(DOCKERFILE, text), (quadlet, quadlet_text)]
    digests = set()
    from_digests = {}
    for path, text_ in containerfiles:
        from_digests[path] = []
        for line in text_.splitlines():
            if not re.match(r"(?i)\s*FROM\s", line):
                continue
            match = re.fullmatch(
                r"(?i)FROM\s+(\S+?):([A-Za-z0-9_.-]+)(?:@(sha256:[0-9a-f]{64}))?"
                r"(?:\s+AS\s+[A-Za-z0-9_.-]+)?",
                line.strip(),
            )
            if not match:
                failures.append(f"{path.name}: unparsable FROM line: {line.strip()}")
                continue
            image, tag, digest = match.group(1), match.group(2), match.group(3)
            if digest:
                from_digests[path].append("@" + digest)
            if is_rolling(image):
                if digest or tag != "latest":
                    failures.append(
                        f"{path.name}: rolling base {image}:{tag} must float"
                        f" on latest, not pinned: {line.strip()}"
                    )
                continue
            if not digest:
                failures.append(f"{path.name}: base image not digest-pinned: {line.strip()}")
                continue
            digests.add((image, tag, digest))
    # A digest in a containerfile outside its checked FROM
    # lines (an ARG, a label) is likewise unchecked.
    for path, text_ in containerfiles:
        if sorted(digest_pins(text_)) != sorted(from_digests[path]):
            failures.append(
                f"{path.name}: digest pins outside the checked"
                " FROM lines have no registry check in this"
                " script; add one"
            )
    # The ui-a11y podman fallback pins its node image by
    # digest in an `image="..."` assignment, outside any FROM
    # line: same freshness check, same --fix rewrite. Exactly
    # one assignment to `image` in any form and no banned
    # name-taking/indirection construct anywhere (see
    # image_assignments), spelled as the one canonical line;
    # a missing, duplicate, override or unparsable spelling
    # (no digest, short digest, unquoted, interpolated)
    # fails closed instead of escaping the check.
    if ui_a11y_error is None:
        assignments = image_assignments(ui_a11y_text)
        canonical = [
            match
            for line in ui_a11y_text.splitlines()
            if (
                match := re.fullmatch(
                    r'[ \t]*image="([A-Za-z0-9][A-Za-z0-9_./:-]*?)'
                    r':([A-Za-z0-9_.-]+)@(sha256:[0-9a-f]{64})"'
                    r"(?:[ \t]+#.*)?[ \t]*",
                    line,
                )
            )
        ]
        if len(assignments) != 1 or len(canonical) != 1:
            failures.append(
                "ui-a11y.sh: expected exactly one canonical"
                ' image="<image>:<tag>@sha256:<digest>" line,'
                f" found {len(assignments)} assignment/banned line(s)"
                + (
                    f": {assignments[0].strip()}"
                    if len(assignments) == 1
                    else ""
                )
            )
        else:
            match = canonical[0]
            digests.add((match.group(1), match.group(2), match.group(3)))
        found = digest_pins(ui_a11y_text)
        if len(found) != 1:
            failures.append(
                "ui-a11y.sh: expected exactly one digest pin,"
                f" found {len(found)}; every digest pin needs a"
                " registry check in this script"
            )
    # A digest pin in any other home likewise has no
    # registry check here: fail closed naming it instead of
    # letting it go stale unseen.
    checked_files = {
        "Dockerfile",
        "contrib/quadlet/Containerfile",
        "scripts/ui-a11y.sh",
    }
    for relative, digest, error in unchecked_digest_files(
        DOCKERFILE.parent, checked_files
    ):
        if error is not None:
            failures.append(f"{relative}: cannot read: {error}")
        else:
            failures.append(
                f"{relative}: digest pin {digest} has no"
                " registry check in this script; add one"
            )
    for image, tag, digest in sorted(digests):
        try:
            current = base_digest_latest(image, tag)
        except Exception as error:
            failures.append(f"image {image}:{tag}: registry lookup failed: {error}")
            continue
        if not isinstance(current, str) or not re.fullmatch(
            r"sha256:[0-9a-f]{64}", current
        ):
            failures.append(
                f"image {image}:{tag}: registry returned a"
                f" malformed digest ({current!r}); refusing to pin it"
            )
            continue
        if digest == current:
            print(f"ok: image {image}:{tag} pinned {digest}, upstream {current}")
        elif fix:
            rewritten = 0
            text, count = rewrite_digest(text, image, tag, digest, current)
            rewritten += count
            quadlet_text, count = rewrite_digest(
                quadlet_text, image, tag, digest, current
            )
            rewritten += count
            ui_a11y_text, count = rewrite_script_image_digest(
                ui_a11y_text, image, tag, digest, current
            )
            rewritten += count
            if rewritten == 0:
                failures.append(
                    f"image {image}:{tag}: digest {digest} not found"
                    " in any pin line to rewrite"
                )
                continue
            bumps.append((f"image {image}:{tag}", digest, current))
        else:
            print(f"STALE: image {image}:{tag} pinned {digest}, upstream {current}")
            failures.append(
                f"image {image}:{tag}: pinned {digest} != upstream {current};"
                " bump the digest in every pin line naming it"
            )

    if failures:
        print("\ntool pins need attention:", file=sys.stderr)
        for failure in failures:
            print(f"  - {failure}", file=sys.stderr)
        # No partial bump reaches disk.
        return 1
    if fix and bumps:
        # Stage every file beside its target, then rename all
        # into place; bumped: lines print only after the write.
        staged = []
        originals = {}
        try:
            for path, content in (
                (DOCKERFILE, text),
                (quadlet, quadlet_text),
                (compose_env, compose_text),
                (ui_a11y, ui_a11y_text),
            ):
                tmp = path.with_name(path.name + ".pin-bump-tmp")
                # Record before writing: a staging write that fails
                # partway still leaves its tmp file for cleanup.
                staged.append((tmp, path))
                originals[path] = path.read_text()
                tmp.write_text(content)
                # The rename replaces the target wholesale:
                # carry its mode over, or an executable pin
                # file (scripts/ui-a11y.sh) loses its bit on
                # any bump and the lint job cannot run it.
                tmp.chmod(stat.S_IMODE(path.stat().st_mode))
            for tmp, path in staged:
                tmp.replace(path)
        except OSError as error:
            for tmp, _ in staged:
                tmp.unlink(missing_ok=True)
            # Roll back any rename that already landed: the tree
            # must never hold a half-bumped set of pin files.
            for path, content in originals.items():
                try:
                    if path.read_text() != content:
                        path.write_text(content)
                except OSError:
                    pass
            print(f"tool pin bump write failed: {error}", file=sys.stderr)
            return 1
        for label, old, new in bumps:
            print(f"bumped: {label} {old} -> {new}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
