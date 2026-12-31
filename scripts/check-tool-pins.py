#!/usr/bin/env python3
"""Check Dockerfile worker-tool pins against their registries.

Exact version ARGs (crates.io/PyPI/npm), the compose example's
image pins (contrib/compose/.env.example), fixed-release base
digests and the ui-a11y gate's node image digest
(scripts/ui-a11y.sh, outside any FROM line) must match
registry/upstream latest; the rolling Tumbleweed base must
carry no digest. A digest pin in any other script has no
registry check here and fails closed. Dependabot cannot see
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

import json
import re
import sys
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

    Returns "ok" (equal), "bump" (behind), "ahead" (newer than
    the registry latest), or "unknown" (unorderable shape).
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
        return "ok"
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


def script_digest_pins(text):
    """Digest pins in a script, full-line comments excluded.

    A comment naming a digest pins nothing; a digest in code
    (assignment, argument, string) is a pin whether or not
    this script checks it.
    """
    code = "\n".join(
        line for line in text.splitlines() if not line.lstrip().startswith("#")
    )
    return re.findall(r"@sha256:[0-9a-f]{64}\b", code)


def rewrite_script_image_digest(text, image, tag, old_digest, new_digest):
    """Rewrite the ui-a11y `image="..."` digest; return (text, count)."""
    pattern = re.compile(
        rf'(?m)^([ \t]*image="{re.escape(image)}:{re.escape(tag)}@)'
        rf'{re.escape(old_digest)}(?=")'
    )
    return pattern.subn(rf"\g<1>{new_digest}", text)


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
    for arg, value in sorted(quadlet_pins.items()):
        if arg not in checked:
            failures.append(
                f"quadlet ARG {arg} has no registry check in this script; add one"
            )
        elif pins.get(arg) != value:
            failures.append(
                f"quadlet ARG {arg}={value} diverges from Dockerfile pin"
                f" {pins.get(arg)}"
            )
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
        if action == "ok" and pinned != current:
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
        else:
            print(f"STALE: {label} pinned {pinned}, registry latest {current}")
            failures.append(
                f"{label}: pinned {pinned} != registry latest {current};"
                " bump the pin in a PR or publish the declared version"
            )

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
        if action == "ok" and bare(pinned) != current:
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

    # Rolling bases float on their tag; fixed-release bases must
    # carry a digest pin.
    def is_rolling(image):
        return image.lower().endswith("opensuse/tumbleweed")

    containerfiles = [(DOCKERFILE, text), (quadlet, quadlet_text)]
    digests = set()
    for path, text_ in containerfiles:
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
    # The ui-a11y podman fallback pins its node image by
    # digest in an `image="..."` assignment, outside any FROM
    # line: same freshness check, same --fix rewrite. Exactly
    # one assignment-shaped image line, spelled canonically;
    # a missing, duplicate or unparsable line (no digest,
    # short digest, unquoted, interpolated) fails closed
    # instead of escaping the check.
    if ui_a11y_error is None:
        assignments = [
            line
            for line in ui_a11y_text.splitlines()
            if re.match(
                r"[ \t]*(?:(?:export|local|readonly|declare)[ \t]+)?"
                r"image[ \t]*\+?=",
                line,
            )
        ]
        match = (
            re.fullmatch(
                r'[ \t]*image="([A-Za-z0-9][A-Za-z0-9_./:-]*?)'
                r':([A-Za-z0-9_.-]+)@(sha256:[0-9a-f]{64})"'
                r"(?:[ \t]+#.*)?[ \t]*",
                assignments[0],
            )
            if len(assignments) == 1
            else None
        )
        if match is None:
            failures.append(
                "ui-a11y.sh: expected exactly one canonical"
                ' image="<image>:<tag>@sha256:<digest>" line,'
                f" found {len(assignments)} assignment(s)"
                + (
                    f": {assignments[0].strip()}"
                    if len(assignments) == 1
                    else ""
                )
            )
        else:
            digests.add((match.group(1), match.group(2), match.group(3)))
        found = script_digest_pins(ui_a11y_text)
        if len(found) != 1:
            failures.append(
                "ui-a11y.sh: expected exactly one digest pin,"
                f" found {len(found)}; every digest pin needs a"
                " registry check in this script"
            )
    # A digest pin in any other (non-test) script likewise
    # has no registry check here: fail closed naming it
    # instead of letting it go stale unseen. Test scripts
    # carry synthetic digests as fixtures, not pins.
    scripts_dir = DOCKERFILE.parent / "scripts"
    for path in sorted(scripts_dir.glob("*.sh")) + sorted(
        scripts_dir.glob("*.py")
    ):
        if path == ui_a11y or "-test." in path.name:
            continue
        try:
            script_text = path.read_text()
        except OSError as error:
            failures.append(f"scripts/{path.name}: cannot read: {error}")
            continue
        for digest in script_digest_pins(script_text):
            failures.append(
                f"scripts/{path.name}: digest pin {digest} has no"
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
