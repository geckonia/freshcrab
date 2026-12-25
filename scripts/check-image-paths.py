#!/usr/bin/env python3
"""Fail when an image workflow's two path lists drift apart.

.github/workflows/docker-image.yml names the image inputs twice:
the pull_request trigger's `paths` list and the dorny/paths-filter
`image` filter that gates main-branch pushes (the push trigger
cannot carry `paths` without breaking tag publishes). The two
lists must stay identical, and every source the Dockerfile copies
from the build context must be covered by them, or a change to an
uncovered input silently skips the image build on one event.

.github/workflows/quadlet-image.yml names its inputs twice too
(the pull_request and push `paths` lists); they must stay
identical and keep covering the compile inputs, worker/** among
them: the daemon embeds worker/brief.md and the templates with
include_str!, so a worker-only change alters the shipped binary.

Overrides for tests: IMAGE_WORKFLOW_YML, IMAGE_DOCKERFILE,
QUADLET_WORKFLOW_YML.
"""

import os
import re
import sys

WORKFLOW = ".github/workflows/docker-image.yml"
QUADLET_WORKFLOW = ".github/workflows/quadlet-image.yml"


def fail(message):
    print(message, file=sys.stderr)
    return 1


def unquote(value):
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
        return value[1:-1]
    return value


def list_after(lines, header):
    """Return (items, problem) for the `- item` list under header.

    Exactly one header must match: a second one would shadow or
    split the list this check exists to compare. Blank and
    comment lines inside the list are skipped; the list ends at
    the first other line. On failure items is None and problem
    names the shape -- "missing", "duplicate", or "empty" -- so
    the diagnostic distinguishes a header that is absent from
    one that is shadowed or carries no entries: each is drift,
    but they are fixed differently.
    """
    headers = [index for index, line in enumerate(lines)
               if re.match(header, line)]
    if not headers:
        return None, "missing"
    if len(headers) > 1:
        return None, "duplicate"
    items = []
    indent = None
    for following in lines[headers[0] + 1:]:
        if not following.strip() or following.lstrip().startswith("#"):
            continue
        match = re.match(r"^(\s*)-\s+(.+?)\s*$", following)
        if match and (indent is None or match.group(1) == indent):
            indent = match.group(1)
            items.append(unquote(strip_comment(match.group(2))))
            continue
        break
    if not items:
        return None, "empty"
    return items, None


def lists_after(lines, header):
    """Every `- item` list under a header, in order.

    The quadlet workflow carries two `paths:` headers (pull_request
    and push); each list is read with the same rules list_after
    applies to a single one. Returns (lists, problem).
    """
    headers = [index for index, line in enumerate(lines)
               if re.match(header, line)]
    lists = []
    for start in headers:
        items = []
        indent = None
        for following in lines[start + 1:]:
            if not following.strip() or following.lstrip().startswith("#"):
                continue
            match = re.match(r"^(\s*)-\s+(.+?)\s*$", following)
            if match and (indent is None or match.group(1) == indent):
                indent = match.group(1)
                items.append(unquote(strip_comment(match.group(2))))
                continue
            break
        if not items:
            return None, "empty"
        lists.append(items)
    return lists, None


def strip_comment(value):
    match = re.match(r"^'([^']*)'|^\"([^\"]*)\"", value)
    if match:
        return match.group(1) if match.group(1) is not None \
            else match.group(2)
    return value.split(" #", 1)[0].strip()


def copy_sources(dockerfile):
    """Build-context sources of every COPY/ADD without --from."""
    sources = []
    pending = ""
    for raw in dockerfile.splitlines():
        line = pending + raw.strip()
        if line.endswith("\\"):
            pending = line[:-1] + " "
            continue
        pending = ""
        match = re.match(r"(?i)(?:COPY|ADD)\s+(.+)$", line)
        if not match:
            continue
        tokens = match.group(1).split()
        if any(token.startswith("--from=") for token in tokens):
            continue
        tokens = [token for token in tokens
                  if not token.startswith("--")]
        # The last token is the destination; the rest are sources.
        if len(tokens) < 2:
            return None
        for source in tokens[:-1]:
            # A remote ADD source is not a build-context input.
            if source.lower().startswith(("http://", "https://")):
                continue
            sources.append(source[2:] if source.startswith("./")
                           else source)
    return sources


def covered(source, patterns, context):
    for pattern in patterns:
        # An exact pattern matches only that path in both the
        # trigger and the filter, so it covers a file source
        # but never a directory source: files under the
        # directory would match neither list. A source that is
        # not a file in the context fails closed the same way.
        if pattern == source and os.path.isfile(
                os.path.join(context, source)):
            return True
        if pattern.endswith("/**"):
            prefix = pattern[:-3]
            if source == prefix or source.startswith(prefix + "/"):
                return True
    return False


def unsupported(patterns):
    """Patterns this check cannot evaluate like GitHub/dorny do.

    Negations, alternates and single-star globs match differently
    in the trigger and the paths filter (and fnmatch-style `*`
    crosses `/` where picomatch does not), so they fail closed
    instead of being read as coverage they may not provide.
    """
    bad = []
    for pattern in patterns:
        if any(segment in (".", "..", "")
               for segment in pattern.split("/")) or "$" in pattern:
            bad.append(pattern)
            continue
        if any(char in pattern for char in "!?+[]{}()\\|"):
            bad.append(pattern)
        elif "*" in pattern and not pattern.endswith("/**"):
            bad.append(pattern)
        elif "*" in pattern[:-3]:
            bad.append(pattern)
    return bad


def main():
    workflow_path = os.environ.get("IMAGE_WORKFLOW_YML", WORKFLOW)
    dockerfile_path = os.environ.get("IMAGE_DOCKERFILE", "Dockerfile")
    try:
        with open(workflow_path, encoding="utf-8") as handle:
            workflow = handle.read()
        with open(dockerfile_path, encoding="utf-8") as handle:
            dockerfile = handle.read()
    except (OSError, UnicodeDecodeError) as error:
        return fail(f"could not read input: {error}")

    lines = workflow.splitlines()
    trigger, problem = list_after(lines, r"^    paths:\s*(#.*)?$")
    if trigger is None:
        return fail(f"{workflow_path}: " + {
            "missing": "no pull_request paths list found",
            "duplicate": "duplicate pull_request paths list header",
            "empty": "pull_request paths list is empty",
        }[problem])
    gate, problem = list_after(lines, r"^            image:\s*(#.*)?$")
    if gate is None:
        return fail(f"{workflow_path}: " + {
            "missing": "no paths-filter image list found",
            "duplicate": "duplicate paths-filter image list header",
            "empty": "paths-filter image list is empty",
        }[problem])
    if len(trigger) != len(set(trigger)) or len(gate) != len(set(gate)):
        return fail(f"{workflow_path}: duplicate entries in an image "
                    "path list")
    if set(trigger) != set(gate):
        only_trigger = sorted(set(trigger) - set(gate))
        only_gate = sorted(set(gate) - set(trigger))
        return fail(
            f"{workflow_path}: pull_request paths and the main-push "
            f"image filter differ; only in pull_request: "
            f"{only_trigger}; only in image filter: {only_gate}")

    bad = unsupported(trigger)
    if bad:
        return fail(
            f"{workflow_path}: image path patterns this check "
            f"cannot evaluate: {bad}")
    context = os.path.dirname(dockerfile_path) or "."
    sources = copy_sources(dockerfile)
    if sources is None:
        return fail(f"{dockerfile_path}: unparsable COPY/ADD instruction")
    bad_sources = [source for source in sources
                   if any(segment in (".", "..", "")
                          for segment in source.split("/"))
                   or "$" in source or "[" in source
                   or source.startswith(("<<", "git@"))]
    if bad_sources:
        return fail(
            f"{dockerfile_path}: COPY/ADD sources this check "
            f"cannot evaluate: {bad_sources}")
    uncovered = [source for source in sources
                 if not covered(source, trigger, context)]
    if uncovered:
        return fail(
            f"{dockerfile_path}: COPY/ADD sources not covered by the "
            f"image path lists in {workflow_path}: {uncovered}")
    for required in ("Dockerfile", ".dockerignore",
                     "Dockerfile.dockerignore", WORKFLOW):
        if required not in trigger:
            return fail(
                f"{workflow_path}: {required} missing from the image "
                "path lists; a change to it would not rebuild the image")
    return check_quadlet()


def check_quadlet():
    """The quadlet workflow's pull_request/push path lists."""
    workflow_path = os.environ.get("QUADLET_WORKFLOW_YML",
                                   QUADLET_WORKFLOW)
    try:
        with open(workflow_path, encoding="utf-8") as handle:
            workflow = handle.read()
    except (OSError, UnicodeDecodeError) as error:
        return fail(f"could not read input: {error}")
    lists, problem = lists_after(workflow.splitlines(),
                                 r"^    paths:\s*(#.*)?$")
    if lists is None:
        return fail(f"{workflow_path}: {problem} quadlet paths list")
    if len(lists) != 2:
        return fail(
            f"{workflow_path}: expected pull_request and push paths "
            f"lists, found {len(lists)}")
    pull_request, push = lists
    if len(pull_request) != len(set(pull_request)) or \
            len(push) != len(set(push)):
        return fail(f"{workflow_path}: duplicate entries in a "
                    "quadlet path list")
    if set(pull_request) != set(push):
        only_pr = sorted(set(pull_request) - set(push))
        only_push = sorted(set(push) - set(pull_request))
        return fail(
            f"{workflow_path}: pull_request paths and push paths "
            f"differ; only in pull_request: {only_pr}; "
            f"only in push: {only_push}")
    bad = unsupported(pull_request)
    if bad:
        return fail(
            f"{workflow_path}: quadlet path patterns this check "
            f"cannot evaluate: {bad}")
    for required in ("contrib/quadlet/**", ".dockerignore", ".containerignore",
                     "contrib/quadlet/Containerfile.dockerignore",
                     "Cargo.toml",
                     "Cargo.lock", "crates/**", "src/**",
                     "worker/**", QUADLET_WORKFLOW):
        if required not in pull_request:
            return fail(
                f"{workflow_path}: {required} missing from the "
                "quadlet path lists; a change to it would not "
                "rebuild the quadlet image")
    return 0


if __name__ == "__main__":
    sys.exit(main())
