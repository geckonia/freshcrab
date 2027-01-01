#!/usr/bin/env python3
"""Tests for scripts/check-tool-pins.py --fix.

Registry lookups are stubbed; the Dockerfile/quadlet/ui-a11y
fixtures are written to a temp tree and the module's DOCKERFILE
path pointed at them, so no network and no repo files are touched.

Run: python3 scripts/check-tool-pins-test.py
"""

import contextlib
import hashlib
import io
import importlib.util
import stat
import sys
import tempfile
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent / "check-tool-pins.py"
spec = importlib.util.spec_from_file_location("check_tool_pins", SCRIPT)
pins = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pins)

FAILURES = []


def check(name, condition, detail=""):
    if condition:
        print(f"ok: {name}")
    else:
        FAILURES.append(name)
        print(f"FAIL: {name} {detail}")


def asserting_docker_hub_tag_latest(image, suffix):
    assert (image, suffix) == ("library/caddy", "-alpine"), (image, suffix)
    return LATEST["caddy"]


def asserting_base_digest_latest(image, tag):
    # Each digest lookup must name exactly its repository and
    # tag: a lookup against any other repository must not
    # pass as a fresh pin.
    if (image, tag) == (
        "registry.opensuse.org/opensuse/bci/bci-minimal",
        "latest",
    ):
        return LATEST["digest"]
    assert (image, tag) == (
        "docker.io/library/node",
        "22-bookworm-slim",
    ), (image, tag)
    return LATEST["node_digest"]


# Version ordering: behind bumps, ahead skips, equal ok, and any
# shape that is not dotted-numeric fails closed as unknown.
check("behind", pins.pin_action("0.4.1", "0.4.2") == "bump")
check("ahead", pins.pin_action("0.4.7", "0.1.0") == "ahead")
check("equal", pins.pin_action("1.3.3", "1.3.3") == "ok")
check("width", pins.pin_action("1.3", "1.3.1") == "bump")
check("width-equal spelling", pins.pin_action("1.3.0", "1.3") == "spelling")
check("width-equal spelling reverse", pins.pin_action("2.0", "2.0.0") == "spelling")
check("prerelease unknown", pins.pin_action("1.0rc1", "1.0") == "unknown")
check("epoch unknown", pins.pin_action("1:1.0", "2.0") == "unknown")
check(
    "geectl series skew behind",
    pins.geectl_series_skew("0.5.11", '[dependencies]\ngeectl = "0.6.0"\n')
    is not None,
)
check(
    "geectl series same patch lag ok",
    pins.geectl_series_skew("0.6.0", '[dependencies]\ngeectl = "0.6.1"\n')
    is None,
)
check(
    "geectl series caret 1.x minor move ok",
    pins.geectl_series_skew("1.3.0", '[dependencies]\ngeectl = "1.2"\n')
    is None,
)
check(
    "geectl series caret major move skew",
    pins.geectl_series_skew("2.0.0", '[dependencies]\ngeectl = "1.2"\n')
    is not None,
)
check(
    "geectl series 1.x pin against 0.x requirement skew",
    pins.geectl_series_skew("1.3.0", '[dependencies]\ngeectl = "0.6.0"\n')
    is not None,
)
check(
    "geectl series table requirement",
    pins.geectl_series_skew(
        "0.6.0", '[dependencies]\ngeectl = { version = "0.6.0" }\n'
    )
    is None,
)
check(
    "geectl series unreadable fails closed",
    pins.geectl_series_skew("0.6.0", "not toml = =") is not None,
)

DOCKERFILE = """\
ARG GEECTL_VERSION=0.4.1
ARG RPMCRAB_VERSION=0.4.7
ARG SPEC_CLEANER_VERSION=1.3.3
ARG OPEN_CODE_REVIEW_VERSION=1.14.15
FROM registry.opensuse.org/opensuse/tumbleweed:latest AS builder
ARG GEECTL_VERSION
"""

COMPOSE_ENV = """\
FRESHCRAB_VERSION=v0.1.4
BUGWARDEN_VERSION=0.9.0
RUPROGRESS_VERSION=0.13.0
CADDY_VERSION=2.10.2-alpine
"""

QUADLET = """\
FROM registry.opensuse.org/opensuse/tumbleweed:latest AS build
FROM registry.opensuse.org/opensuse/bci/bci-minimal:latest@sha256:{old}
""".format(old="a" * 64)

UI_A11Y = (
    "#!/usr/bin/env bash\n"
    '    image="docker.io/library/node:22-bookworm-slim@sha256:'
    + "d" * 64
    + '"\n'
)


def write_htmx_fixtures(root, version="2.0.11", content=None):
    # The vendored htmx pin fixtures: version constant,
    # content-hash pin, include path, vendored file (which
    # names its version inside) and licence agree.
    if content is None:
        content = f'var htmx={{version:"{version}"}};\n'
    digest = hashlib.sha256(content.encode()).hexdigest()
    webui_path = root / "crates/freshcrab-ui/src/webui.rs"
    webui_path.parent.mkdir(parents=True, exist_ok=True)
    webui_path.write_text(
        f'pub const HTMX_VERSION: &str = "{version}";\n'
        f'pub const HTMX_SHA256: &str =\n    "{digest}";\n'
        f'pub const HTMX_JS: &str = include_str!("../assets/htmx-{version}.min.js");\n'
    )
    assets_dir = root / "crates/freshcrab-ui/assets"
    assets_dir.mkdir(parents=True, exist_ok=True)
    (assets_dir / f"htmx-{version}.min.js").write_text(content)
    (assets_dir / "htmx-LICENSE").write_text("Zero-Clause BSD\n")


def run_fix(
    latest,
    dockerfile=DOCKERFILE,
    quadlet=QUADLET,
    compose=COMPOSE_ENV,
    ui_a11y=UI_A11Y,
    extra_files=None,
    mode=("--fix",),
    htmx_version="2.0.11",
    htmx_content=None,
    htmx_tamper=None,
    htmx_mutate=None,
    cargo='[dependencies]\ngeectl = "0.4.0"\n',
):
    """Run main(mode) against fixtures.

    Returns (rc, docker, quad, env, ui_a11y). A ui_a11y of
    None leaves scripts/ui-a11y.sh absent; extra_files maps
    repository-relative paths to contents written there.
    """
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "contrib/quadlet").mkdir(parents=True)
        (root / "contrib/compose").mkdir(parents=True)
        (root / "scripts").mkdir(parents=True)
        docker_path = root / "Dockerfile"
        quadlet_path = root / "contrib/quadlet/Containerfile"
        compose_path = root / "contrib/compose/.env.example"
        ui_a11y_path = root / "scripts/ui-a11y.sh"
        docker_path.write_text(dockerfile)
        (root / "Cargo.toml").write_text(cargo)
        quadlet_path.write_text(quadlet)
        compose_path.write_text(compose)
        if ui_a11y is not None:
            ui_a11y_path.write_text(ui_a11y)
            # Committed executable, executed directly by lint:
            # a bump must not strip the bit (see below).
            ui_a11y_path.chmod(0o755)
        docker_path.chmod(0o640)
        write_htmx_fixtures(root, htmx_version, htmx_content)
        if htmx_mutate is not None:
            htmx_mutate(root)
        if htmx_tamper is not None:
            vendored = (
                root
                / "crates/freshcrab-ui/assets"
                / f"htmx-{htmx_version}.min.js"
            )
            vendored.write_text(htmx_tamper)
        for name, content in (extra_files or {}).items():
            extra_path = root / name
            extra_path.parent.mkdir(parents=True, exist_ok=True)
            extra_path.write_text(content)
        saved = (
            pins.DOCKERFILE,
            pins.crates_latest,
            pins.pypi_latest,
            pins.npm_latest,
            pins.base_digest_latest,
            pins.docker_hub_tag_latest,
        )
        pins.DOCKERFILE = docker_path
        pins.crates_latest = lambda crate: latest[crate]
        pins.pypi_latest = lambda package: latest[package]
        pins.npm_latest = lambda package: latest[package]
        def base_digest_latest(image, tag):
            # Each digest lookup must name exactly its
            # repository and tag (quadlet runtime, ui-a11y
            # node): a lookup against any other repository
            # must not pass as a fresh pin.
            if (image, tag) == (
                "registry.opensuse.org/opensuse/bci/bci-minimal",
                "latest",
            ):
                return latest["digest"]
            assert (image, tag) == (
                "docker.io/library/node",
                "22-bookworm-slim",
            ), (image, tag)
            return latest["node_digest"]

        pins.base_digest_latest = base_digest_latest
        def docker_hub_tag_latest(image, suffix):
            assert (image, suffix) == ("library/caddy", "-alpine"), (
                image,
                suffix,
            )
            return latest["caddy"]

        pins.docker_hub_tag_latest = docker_hub_tag_latest
        try:
            rc = pins.main(list(mode))
        finally:
            (
                pins.DOCKERFILE,
                pins.crates_latest,
                pins.pypi_latest,
                pins.npm_latest,
                pins.base_digest_latest,
                pins.docker_hub_tag_latest,
            ) = saved
        global LAST_MODES
        LAST_MODES = {
            "docker": stat.S_IMODE(docker_path.stat().st_mode),
            "ui_a11y": (
                stat.S_IMODE(ui_a11y_path.stat().st_mode)
                if ui_a11y_path.exists()
                else None
            ),
        }
        return (
            rc,
            docker_path.read_text(),
            quadlet_path.read_text(),
            compose_path.read_text(),
            ui_a11y_path.read_text() if ui_a11y_path.exists() else None,
        )


LATEST = {
    "geectl": "0.4.2",  # behind: bumps
    "rpmcrab": "0.1.0",  # ahead of registry: skipped
    "spec-cleaner": "1.3.3",  # equal
    "@alibaba-group/open-code-review": "1.15.0",  # behind: bumps
    "digest": "sha256:" + "b" * 64,  # moved: bumps
    "node_digest": "sha256:" + "c" * 64,  # moved: bumps
    "freshcrab": "0.2.1",  # compose pin behind: bumps, v prefix kept
    "bugwarden": "0.9.0",  # compose pin equal
    "ruprogress-mcp": "0.14.0",  # compose pin behind: bumps
    "caddy": "2.11.9",  # compose pin behind: bumps, -alpine kept
    "htmx.org": "2.0.11",  # vendored pin equal
}

rc, docker, quad, compose, ui_a11y = run_fix(LATEST)
check("fix rc", rc == 0, f"rc={rc}")
check("geectl bumped", "ARG GEECTL_VERSION=0.4.2" in docker)
check("rpmcrab ahead untouched", "ARG RPMCRAB_VERSION=0.4.7" in docker)
check("ocr bumped", "ARG OPEN_CODE_REVIEW_VERSION=1.15.0" in docker)
check("bare ARG untouched", "\nARG GEECTL_VERSION\n" in docker)
check(
    "digest bumped",
    "FROM registry.opensuse.org/opensuse/bci/bci-minimal:latest@sha256:"
    + "b" * 64
    + "\n"
    in quad,
)
check("quadlet rolling builder untouched", "opensuse/tumbleweed:latest AS build" in quad)
check("rolling base untouched", "opensuse/tumbleweed:latest" in docker)
check("compose freshcrab bumped", "FRESHCRAB_VERSION=v0.2.1" in compose)
check("compose bugwarden untouched", "BUGWARDEN_VERSION=0.9.0" in compose)
check("compose ruprogress bumped", "RUPROGRESS_VERSION=0.14.0" in compose)
check("compose caddy bumped", "CADDY_VERSION=2.11.9-alpine" in compose)
check(
    "ui-a11y node digest bumped",
    'image="docker.io/library/node:22-bookworm-slim@sha256:' + "c" * 64 + '"'
    in ui_a11y,
)

# Nothing behind: no rewrite, rc 0.
current = dict(
    LATEST,
    geectl="0.4.1",
    digest="sha256:" + "a" * 64,
    node_digest="sha256:" + "d" * 64,
    freshcrab="0.1.4",
    **{"ruprogress-mcp": "0.13.0", "caddy": "2.10.2"},
)
current["@alibaba-group/open-code-review"] = "1.14.15"
rc, docker, quad, compose, ui_a11y = run_fix(current)
check("no-op rc", rc == 0 and docker == DOCKERFILE and quad == QUADLET and compose == COMPOSE_ENV and ui_a11y == UI_A11Y)

# An unrelated bump stages and replaces every pin file, the
# executable ui-a11y.sh included: modes survive the replace,
# or the bump commit breaks the lint job that runs it.
unrelated = dict(current, geectl="0.4.2")
rc, docker, quad, compose, ui_a11y = run_fix(unrelated)
check("unrelated bump rc", rc == 0, f"rc={rc}")
check("unrelated bump leaves ui-a11y content", ui_a11y == UI_A11Y)
check(
    "unrelated bump keeps ui-a11y executable",
    LAST_MODES["ui_a11y"] == 0o755,
    f"mode={oct(LAST_MODES['ui_a11y'])}",
)
check(
    "unrelated bump keeps dockerfile mode",
    LAST_MODES["docker"] == 0o640,
    f"mode={oct(LAST_MODES['docker'])}",
)

# Cross-series geectl skew: --fix judges the series
# against the rewritten pin, so a registry latest in the
# daemon series repairs the skew (and unrelated bumps
# land with it) instead of the pre-fix skew blocking
# every write. A latest still out of series, and check
# mode, keep failing with no partial writes.
skewed_dockerfile = DOCKERFILE.replace(
    "ARG GEECTL_VERSION=0.4.1", "ARG GEECTL_VERSION=0.5.11"
)
skewed_cargo = '[dependencies]\ngeectl = "0.6.0"\n'
cross_series = dict(
    current, geectl="0.6.0", **{"@alibaba-group/open-code-review": "1.15.0"}
)
rc, docker, quad, compose, ui_a11y = run_fix(
    cross_series, dockerfile=skewed_dockerfile, cargo=skewed_cargo
)
check("cross-series fix rc", rc == 0, f"rc={rc}")
check("cross-series fix rewrites geectl", "ARG GEECTL_VERSION=0.6.0" in docker)
check(
    "cross-series fix lands unrelated bump",
    "ARG OPEN_CODE_REVIEW_VERSION=1.15.0" in docker,
)
unresolved = dict(cross_series, geectl="0.5.12")
rc, docker, quad, compose, ui_a11y = run_fix(
    unresolved, dockerfile=skewed_dockerfile, cargo=skewed_cargo
)
check("unresolved skew fix fails", rc == 1, f"rc={rc}")
check(
    "unresolved skew writes nothing",
    docker == skewed_dockerfile and compose == COMPOSE_ENV,
)
rc, docker, *_ = run_fix(
    cross_series,
    dockerfile=skewed_dockerfile,
    cargo=skewed_cargo,
    mode=(),
)
check(
    "cross-series check mode fails",
    rc == 1 and docker == skewed_dockerfile,
    f"rc={rc}",
)
# Direct check-mode skew: the registry latest matches
# the pinned version (rpmcrab latest likewise, so its
# ahead pin cannot fail freshness either), so only the
# series skew can fail the run.
rc, docker, *_ = run_fix(
    dict(current, geectl="0.5.11", rpmcrab="0.4.7"),
    dockerfile=skewed_dockerfile,
    cargo=skewed_cargo,
    mode=(),
)
check(
    "direct check-mode skew fails at latest pin",
    rc == 1 and docker == skewed_dockerfile,
    f"rc={rc}",
)
# Caret at or above 1.0 in check mode: a 1.3.0 pin at
# registry latest satisfies a 1.2 requirement, so no
# skew stands and the run passes.
caret_dockerfile = DOCKERFILE.replace(
    "ARG GEECTL_VERSION=0.4.1", "ARG GEECTL_VERSION=1.3.0"
)
rc, docker, *_ = run_fix(
    dict(current, geectl="1.3.0", rpmcrab="0.4.7"),
    dockerfile=caret_dockerfile,
    cargo='[dependencies]\ngeectl = "1.2"\n',
    mode=(),
)
check(
    "check-mode caret 1.x pin passes",
    rc == 0 and docker == caret_dockerfile,
    f"rc={rc}",
)

# Quadlet divergence is the same class: a bump rewrites
# both files to the registry latest, so --fix repairs a
# diverged quadlet pin; with nothing to bump the
# divergence stands and nothing is written.
diverged_quadlet = QUADLET + "ARG GEECTL_VERSION=0.4.0\n"
rc, docker, quad, *_ = run_fix(
    dict(current, geectl="0.4.2"), quadlet=diverged_quadlet
)
check("diverged quadlet fix rc", rc == 0, f"rc={rc}")
check(
    "diverged quadlet fix rewrites both",
    "ARG GEECTL_VERSION=0.4.2" in docker
    and "ARG GEECTL_VERSION=0.4.2" in quad,
)
rc, docker, quad, *_ = run_fix(current, quadlet=diverged_quadlet)
check(
    "diverged quadlet without bump fails",
    rc == 1 and docker == DOCKERFILE and quad == diverged_quadlet,
    f"rc={rc}",
)

# A stale vendored htmx pin fails in fix mode too: the file
# and the version move together in a reviewed vendoring
# change, never by rewriting the pin alone.
stale_htmx = dict(current, **{"htmx.org": "2.0.12"})
rc, docker, quad, compose, ui_a11y = run_fix(stale_htmx)
check("stale htmx fails closed", rc == 1, f"rc={rc}")

# A null npm latest is a successful lookup with no
# version: validated and failed, never skipped. A
# vendored pin ahead of the registry fails too, without
# suggesting the older release.
null_htmx = dict(current, **{"htmx.org": None})
rc, *_ = run_fix(null_htmx)
check("null htmx latest fails closed", rc == 1, f"rc={rc}")
ahead_htmx = dict(current, **{"htmx.org": "2.0.10"})
ahead_out = io.StringIO()
with contextlib.redirect_stdout(ahead_out), contextlib.redirect_stderr(ahead_out):
    rc, *_ = run_fix(ahead_htmx)
check("ahead htmx fails closed", rc == 1, f"rc={rc}")
check(
    "ahead htmx never suggests a downgrade",
    "never vendor the older release" in ahead_out.getvalue()
    and "vendor the new release" not in ahead_out.getvalue(),
    ahead_out.getvalue(),
)

# Vendored content is pinned, not just the label: bytes
# substituted after the hash pin was written fail, and so
# does a renamed old release whose hash pin was updated
# to match it but which names the old version inside.
rc, *_ = run_fix(
    current, htmx_tamper='var htmx={version:"2.0.11"};/*tampered*/\n'
)
check("tampered htmx content fails closed", rc == 1, f"rc={rc}")
rc, *_ = run_fix(
    current, htmx_content='var htmx={version:"2.0.10"};\n'
)
check("renamed old htmx fails closed", rc == 1, f"rc={rc}")

# Structural htmx checks, exercised from incomplete
# fixtures: a missing or duplicate hash pin, an absent
# or empty licence or vendored script, and a mismatched
# include path each fail naming the structural defect,
# never a registry verdict. An unreadable webui.rs
# reports the read failure alone, with no misleading
# missing-pin error beside it.
def _webui(root):
    return root / "crates/freshcrab-ui/src/webui.rs"


def _assets(root):
    return root / "crates/freshcrab-ui/assets"


def _edit_webui(transform):
    def mutate(root):
        path = _webui(root)
        path.write_text(transform(path.read_text()))

    return mutate


for label, mutate, needle in (
    (
        "missing HTMX_SHA256",
        _edit_webui(
            lambda text: "\n".join(
                line
                for line in text.splitlines()
                if "HTMX_SHA256" not in line
                and not line.strip().startswith('"')
            )
            + "\n"
        ),
        "expected exactly one HTMX_SHA256 pin in webui.rs, found 0",
    ),
    (
        "duplicate HTMX_SHA256",
        _edit_webui(
            lambda text: text
            + 'pub const HTMX_SHA256: &str =\n    "'
            + "0" * 64
            + '";\n'
        ),
        "expected exactly one HTMX_SHA256 pin in webui.rs, found 2",
    ),
    (
        "missing HTMX_VERSION",
        _edit_webui(
            lambda text: text.replace(
                'pub const HTMX_VERSION: &str = "2.0.11";\n', ""
            )
        ),
        "expected exactly one HTMX_VERSION pin in webui.rs, found 0",
    ),
    (
        "duplicate HTMX_VERSION",
        _edit_webui(
            lambda text: text
            + 'pub const HTMX_VERSION: &str = "2.0.11";\n'
        ),
        "expected exactly one HTMX_VERSION pin in webui.rs, found 2",
    ),
    (
        "mismatched htmx include path",
        _edit_webui(
            lambda text: text.replace(
                "htmx-2.0.11.min.js", "htmx-2.0.10.min.js"
            )
        ),
        "does not include the vendored htmx-2.0.11.min.js",
    ),
    (
        "absent htmx licence",
        lambda root: (_assets(root) / "htmx-LICENSE").unlink(),
        "htmx-LICENSE missing or empty beside the vendored file",
    ),
    (
        "empty htmx licence",
        lambda root: (_assets(root) / "htmx-LICENSE").write_text(""),
        "htmx-LICENSE missing or empty beside the vendored file",
    ),
    (
        "absent vendored htmx script",
        lambda root: (_assets(root) / "htmx-2.0.11.min.js").unlink(),
        "vendored file htmx-2.0.11.min.js missing or empty",
    ),
    (
        "empty vendored htmx script",
        lambda root: (_assets(root) / "htmx-2.0.11.min.js").write_text(""),
        "vendored file htmx-2.0.11.min.js missing or empty",
    ),
):
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
        rc, *_ = run_fix(current, htmx_mutate=mutate)
    check(f"{label} fails closed", rc == 1, f"rc={rc}")
    check(
        f"{label} named",
        needle in out.getvalue(),
        out.getvalue(),
    )

out = io.StringIO()
with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
    rc, *_ = run_fix(
        current, htmx_mutate=lambda root: _webui(root).unlink()
    )
check("unreadable webui.rs fails closed", rc == 1, f"rc={rc}")
check(
    "unreadable webui.rs names the read failure alone",
    "cannot read webui.rs" in out.getvalue()
    and "HTMX_VERSION pin" not in out.getvalue(),
    out.getvalue(),
)

# Width-equal htmx spelling (2.0 pinned, 2.0.0 latest,
# and the reverse) is a spelling mismatch, never a
# vendor-the-new-release stale verdict.
for pinned, latest in (("2.0", "2.0.0"), ("2.0.0", "2.0")):
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
        rc, *_ = run_fix(
            dict(current, **{"htmx.org": latest}),
            htmx_version=pinned,
        )
    check(
        f"width-equal htmx {pinned} vs {latest} fails closed",
        rc == 1,
        f"rc={rc}",
    )
    check(
        f"width-equal htmx {pinned} vs {latest} is spelling",
        "orders equal" in out.getvalue()
        and "vendor the new release" not in out.getvalue(),
        out.getvalue(),
    )

# A hard failure (unorderable version) writes nothing at all, even
# though another pin was bumpable: no partial bump reaches a PR.
bad = dict(LATEST, **{"spec-cleaner": "1.4rc1"})
rc, docker, quad, compose, ui_a11y = run_fix(bad)
check("unknown fails closed", rc == 1, f"rc={rc}")
check("no partial write", docker == DOCKERFILE and quad == QUADLET and compose == COMPOSE_ENV and ui_a11y == UI_A11Y)

# A registry lookup failure is likewise hard and write-free.
def boom(crate):
    raise OSError("registry down")


with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    (root / "contrib/quadlet").mkdir(parents=True)
    (root / "contrib/compose").mkdir(parents=True)
    (root / "scripts").mkdir(parents=True)
    (root / "Dockerfile").write_text(DOCKERFILE)
    (root / "Cargo.toml").write_text('[dependencies]\ngeectl = "0.4.0"\n')
    (root / "contrib/quadlet/Containerfile").write_text(QUADLET)
    (root / "contrib/compose/.env.example").write_text(COMPOSE_ENV)
    (root / "scripts/ui-a11y.sh").write_text(UI_A11Y)
    write_htmx_fixtures(root)
    saved = (
        pins.DOCKERFILE,
        pins.crates_latest,
        pins.pypi_latest,
        pins.npm_latest,
        pins.base_digest_latest,
        pins.docker_hub_tag_latest,
    )
    pins.DOCKERFILE = root / "Dockerfile"
    pins.crates_latest = boom
    pins.pypi_latest = lambda package: LATEST[package]
    pins.npm_latest = lambda package: LATEST[package]
    pins.base_digest_latest = asserting_base_digest_latest
    pins.docker_hub_tag_latest = asserting_docker_hub_tag_latest
    try:
        rc = pins.main(["--fix"])
    finally:
        (
            pins.DOCKERFILE,
            pins.crates_latest,
            pins.pypi_latest,
            pins.npm_latest,
            pins.base_digest_latest,
            pins.docker_hub_tag_latest,
        ) = saved
    check("lookup failure rc", rc == 1, f"rc={rc}")
    check(
        "lookup failure write-free",
        (root / "Dockerfile").read_text() == DOCKERFILE
        and (root / "scripts/ui-a11y.sh").read_text() == UI_A11Y,
    )

# Check mode fails on a pin ahead of its registry.
with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    (root / "contrib/quadlet").mkdir(parents=True)
    (root / "contrib/compose").mkdir(parents=True)
    (root / "scripts").mkdir(parents=True)
    (root / "Dockerfile").write_text(DOCKERFILE)
    (root / "Cargo.toml").write_text('[dependencies]\ngeectl = "0.4.0"\n')
    (root / "contrib/quadlet/Containerfile").write_text(QUADLET)
    (root / "contrib/compose/.env.example").write_text(COMPOSE_ENV)
    (root / "scripts/ui-a11y.sh").write_text(UI_A11Y)
    write_htmx_fixtures(root)
    saved = (
        pins.DOCKERFILE,
        pins.crates_latest,
        pins.pypi_latest,
        pins.npm_latest,
        pins.base_digest_latest,
        pins.docker_hub_tag_latest,
    )
    pins.DOCKERFILE = root / "Dockerfile"
    pins.crates_latest = lambda crate: LATEST[crate]
    pins.pypi_latest = lambda package: LATEST[package]
    pins.npm_latest = lambda package: LATEST[package]
    pins.base_digest_latest = asserting_base_digest_latest
    pins.docker_hub_tag_latest = asserting_docker_hub_tag_latest
    try:
        rc = pins.main([])
    finally:
        (
            pins.DOCKERFILE,
            pins.crates_latest,
            pins.pypi_latest,
            pins.npm_latest,
            pins.base_digest_latest,
            pins.docker_hub_tag_latest,
        ) = saved
    check("check mode ahead fails", rc == 1, f"rc={rc}")

# A malformed registry digest is a hard failure, never pinned
# verbatim into a FROM or image line, and writes nothing.
for malformed in ("garbage", "", "sha256:" + "b" * 64 + " AS evil", None):
    bad_digest = dict(LATEST, digest=malformed)
    rc, docker, quad, compose, ui_a11y = run_fix(bad_digest)
    check(f"malformed digest {malformed!r} fails", rc == 1, f"rc={rc}")
    check(
        f"malformed digest {malformed!r} write-free",
        docker == DOCKERFILE and quad == QUADLET and compose == COMPOSE_ENV and ui_a11y == UI_A11Y,
    )

# A registry returning no latest version (null) is a named hard
# failure, not a crash, and writes nothing.
null_latest = dict(LATEST, geectl=None)
rc, docker, quad, compose, ui_a11y = run_fix(null_latest)
check("null latest fails", rc == 1, f"rc={rc}")
check("null latest write-free", docker == DOCKERFILE and quad == QUADLET and compose == COMPOSE_ENV and ui_a11y == UI_A11Y)

# An absurd digit count from a registry is an unorderable version,
# not a crash.
huge = dict(LATEST, geectl="9" * 5000 + ".0")
rc, docker, quad, compose, ui_a11y = run_fix(huge)
check("huge-digit latest fails", rc == 1, f"rc={rc}")
check("huge-digit write-free", docker == DOCKERFILE and quad == QUADLET and compose == COMPOSE_ENV and ui_a11y == UI_A11Y)

# An unchecked compose pin escapes nothing: a trailing comment,
# spaces around `=` or an `export` prefix still counts as a pin
# assignment and fails closed, write-free.
for label, extra in (
    ("unchecked trailing-comment", "NEWTOOL_VERSION=1.0.0 # pinned\n"),
    ("unchecked spaced", "NEWTOOL_VERSION =1.0.0\n"),
    ("unchecked exported", "export NEWTOOL_VERSION=1.0.0\n"),
    ("duplicate checked", "FRESHCRAB_VERSION=v0.2.1\n"),
):
    rc, docker, quad, compose, ui_a11y = run_fix(LATEST, compose=COMPOSE_ENV + extra)
    check(f"{label} compose pin fails", rc == 1, f"rc={rc}")
    check(
        f"{label} compose pin write-free",
        docker == DOCKERFILE and quad == QUADLET and compose == COMPOSE_ENV + extra and ui_a11y == UI_A11Y,
    )

# A checked pin with a trailing comment still bumps, comment kept.
commented = COMPOSE_ENV.replace(
    "CADDY_VERSION=2.10.2-alpine", "CADDY_VERSION=2.10.2-alpine # reverse proxy"
)
rc, docker, quad, compose, ui_a11y = run_fix(LATEST, compose=commented)
check("commented caddy rc", rc == 0, f"rc={rc}")
check(
    "commented caddy bumped, comment kept",
    "CADDY_VERSION=2.11.9-alpine # reverse proxy" in compose,
)

# Docker Hub latest follows pagination past page one.
pages = {
    "https://hub.docker.com/v2/repositories/library/caddy/tags"
    "?page_size=100&name=alpine": {
        "results": [{"name": "2.10.2-alpine"}, {"name": "2-alpine"}],
        "next": "https://hub.docker.com/v2/repositories/library/caddy/tags?page=2",
    },
    "https://hub.docker.com/v2/repositories/library/caddy/tags?page=2": {
        "results": [{"name": "2.11.9-alpine"}],
        "next": None,
    },
}
saved_fetch = pins.fetch_json
pins.fetch_json = lambda url: pages[url]
try:
    check(
        "docker hub pagination",
        pins.docker_hub_tag_latest("library/caddy", "-alpine") == "2.11.9",
    )
finally:
    pins.fetch_json = saved_fetch

# Spelling validation fails closed: a pin value spelled
# non-canonically (missing/extra prefix or suffix, leading
# zeros) names a different image tag than the registry version
# it compares equal to, and a near-miss pin name (typo'd suffix,
# lowercase, hyphenated) is a dead line an operator can edit
# believing it bumped. Both fail, write-free, in the compose
# env and in Dockerfile/quadlet ARGs alike.
for label, compose in (
    ("freshcrab missing v", COMPOSE_ENV.replace("FRESHCRAB_VERSION=v0.1.4", "FRESHCRAB_VERSION=0.1.4")),
    ("bugwarden extra v", COMPOSE_ENV.replace("BUGWARDEN_VERSION=0.9.0", "BUGWARDEN_VERSION=v0.9.0")),
    ("ruprogress extra v", COMPOSE_ENV.replace("RUPROGRESS_VERSION=0.13.0", "RUPROGRESS_VERSION=v0.13.0")),
    ("caddy missing alpine", COMPOSE_ENV.replace("CADDY_VERSION=2.10.2-alpine", "CADDY_VERSION=2.10.2")),
    ("compose leading zero", COMPOSE_ENV.replace("BUGWARDEN_VERSION=0.9.0", "BUGWARDEN_VERSION=0.09.0")),
    ("compose width-equal", COMPOSE_ENV.replace("BUGWARDEN_VERSION=0.9.0", "BUGWARDEN_VERSION=0.9")),
    ("compose typo name", COMPOSE_ENV + "FRESHCRAB_VERZION=v9.9.9\n"),
    ("compose plural name", COMPOSE_ENV + "FRESHCRAB_VERSIONS=v9.9.9\n"),
    ("compose lowercase name", COMPOSE_ENV + "freshcrab_version=v9.9.9\n"),
    ("compose hyphen name", COMPOSE_ENV + "FRESHCRAB-VERSION=v9.9.9\n"),
    ("compose uppercase export", COMPOSE_ENV + "EXPORT FRESHCRAB_VERSION=v9.9.9\n"),
):
    rc, docker, quad, env, ui_a11y = run_fix(LATEST, compose=compose)
    check(f"{label} compose spelling fails", rc == 1, f"rc={rc}")
    check(
        f"{label} compose spelling write-free",
        docker == DOCKERFILE and quad == QUADLET and env == compose and ui_a11y == UI_A11Y,
    )
for label, dockerfile, quadlet in (
    ("arg leading zero", DOCKERFILE.replace("ARG GEECTL_VERSION=0.4.1", "ARG GEECTL_VERSION=0.04.1"), QUADLET),
    ("arg width-equal", DOCKERFILE.replace("ARG GEECTL_VERSION=0.4.1", "ARG GEECTL_VERSION=0.4.2.0"), QUADLET),
    ("arg typo name", DOCKERFILE + "ARG GEECTL_VERZION=9.9.9\n", QUADLET),
    ("arg plural name", DOCKERFILE + "ARG GEECTL_VERSIONS=9.9.9\n", QUADLET),
    ("arg lowercase name", DOCKERFILE + "ARG geectl_version=9.9.9\n", QUADLET),
    ("quadlet typo name", DOCKERFILE, QUADLET + "ARG RPMCRAB_VERZION=9.9.9\n"),
):
    rc, docker, quad, env, ui_a11y = run_fix(LATEST, dockerfile=dockerfile, quadlet=quadlet)
    check(f"{label} spelling fails", rc == 1, f"rc={rc}")
    check(
        f"{label} spelling write-free",
        docker == dockerfile and quad == quadlet and env == COMPOSE_ENV and ui_a11y == UI_A11Y,
    )

# A non-canonical registry spelling is never pinned verbatim.
rc, docker, quad, env, ui_a11y = run_fix(dict(LATEST, geectl="0.04.2"))
check("registry leading zero fails", rc == 1, f"rc={rc}")
check("registry leading zero write-free", docker == DOCKERFILE and quad == QUADLET and env == COMPOSE_ENV and ui_a11y == UI_A11Y)

# Non-pin compose assignments are not pins and pass untouched.
rc, docker, quad, env, ui_a11y = run_fix(
    LATEST,
    compose=COMPOSE_ENV + "COMPOSE_PROFILES=core\nFRESHCRAB_UI_PORT=8080\n",
)
check("non-pin compose vars pass", rc == 0, f"rc={rc}")

# The ui-a11y node digest is a pin like any other: a missing
# script or image line, or an unparsable/duplicate/extra
# digest spelling, fails closed and writes nothing, instead
# of escaping the freshness check.
node_line = (
    'image="docker.io/library/node:22-bookworm-slim@sha256:'
    + "d" * 64
    + '"\n'
)
for label, ui in (
    ("missing image line", "#!/usr/bin/env bash\n"),
    ("image without digest", 'image="docker.io/library/node:22-bookworm-slim"\n'),
    (
        "image short digest",
        'image="docker.io/library/node:22-bookworm-slim@sha256:'
        + "d" * 63
        + '"\n',
    ),
    (
        "image uppercase digest",
        'image="docker.io/library/node:22-bookworm-slim@sha256:'
        + "D" * 64
        + '"\n',
    ),
    (
        "image unquoted",
        "image=docker.io/library/node:22-bookworm-slim@sha256:"
        + "d" * 64
        + "\n",
    ),
    (
        "image single-quoted",
        "image='docker.io/library/node:22-bookworm-slim@sha256:"
        + "d" * 64
        + "'\n",
    ),
    (
        "image interpolated",
        'image="docker.io/library/node:${TAG}@sha256:' + "d" * 64 + '"\n',
    ),
    ("exported image", "export " + node_line),
    ("duplicate image line", UI_A11Y + node_line),
    (
        "extra digest in ui-a11y",
        UI_A11Y + 'other="docker.io/library/node:22@sha256:' + "e" * 64 + '"\n',
    ),
    (
        "extra bare digest in ui-a11y",
        UI_A11Y + 'digest="sha256:' + "e" * 64 + '"\n',
    ),
):
    rc, docker, quad, compose, ui_a11y = run_fix(LATEST, ui_a11y=ui)
    check(f"{label} fails", rc == 1, f"rc={rc}")
    check(
        f"{label} write-free",
        docker == DOCKERFILE
        and quad == QUADLET
        and compose == COMPOSE_ENV
        and ui_a11y == ui,
    )
# An override of `image` after the canonical line escapes
# nothing, whatever its spelling: chained, conditional,
# declared with flags, subscripted, appended, printf -v,
# read/for/unset, parameter-expansion assignment, eval and
# nameref indirection all count as assignments and fail
# closed, even carrying no digest of their own (the digest
# count alone would pass every line below). The name-taking
# and indirection constructs are banned anywhere, in any
# command position and with any argument, quoted or
# dynamic -- source/. behind a brace group, else, a case
# arm (no space after its `)` counts) or builtin, a quoted
# printf -v name, a local nameref, a line continuation
# between for/select and the name,
# read/declare/unset/getopts/mapfile naming a dynamic
# "$name" -- because the script needs none of them and no
# spelling is judged safe.
for label, override in (
    ("chained image override", 'true && image="docker.io/library/node:22"\n'),
    ("semicolon image override", 'true; image="docker.io/library/node:22"\n'),
    ("piped image override", 'true | image="docker.io/library/node:22"\n'),
    (
        "conditional image override",
        'if true; then image="docker.io/library/node:22"; fi\n',
    ),
    (
        "loop-body image override",
        'while true; do image="docker.io/library/node:22"; break; done\n',
    ),
    ("declare-flag image override", 'declare -r image="docker.io/library/node:22"\n'),
    ("declare-flags image override", 'declare -rx image="docker.io/library/node:22"\n'),
    ("typeset-flag image override", 'typeset -r image="docker.io/library/node:22"\n'),
    ("local-flag image override", 'local -r image="docker.io/library/node:22"\n'),
    ("readonly image override", 'readonly image="docker.io/library/node:22"\n'),
    ("export image override", 'export image="docker.io/library/node:22"\n'),
    ("subscript image override", 'image[0]="docker.io/library/node:22"\n'),
    ("append image override", 'image+=":22"\n'),
    ("array image override", 'image=("docker.io/library/node:22")\n'),
    ("printf -v image override", "printf -v image %s docker.io/library/node:22\n"),
    ("printf -vimage override", "printf -vimage %s docker.io/library/node:22\n"),
    ("bare local image", "local image\n"),
    ("bare declare image", "declare image\n"),
    ("read image override", "read -r image <<<docker.io/library/node:22\n"),
    ("for image override", "for image in docker.io/library/node:22; do :; done\n"),
    ("unset image", "unset image\n"),
    ("expansion image override", ': "${image:=docker.io/library/node:22}"\n'),
    ("env-prefix image", 'image="docker.io/library/node:22" true\n'),
    ("subshell image override", '(image="docker.io/library/node:22")\n'),
    ("eval image override", "eval 'image=docker.io/library/node:22'\n"),
    ("nameref image override", "declare -n ref=image; ref=docker.io/library/node:22\n"),
    ("bare declare -- image", "declare -- image\n"),
    ("dynamic printf -v override", 'printf -v "$name" %s docker.io/library/node:22\n'),
    ("sourced image override", ". ./lib.sh\n"),
    ("source image override", "source ./lib.sh\n"),
    ("quoted printf -v image", 'printf -v "image" %s docker.io/library/node:22\n'),
    ("single-quoted printf -v image", "printf -v 'image' %s docker.io/library/node:22\n"),
    ("quoted printf -v flag", 'printf "-v" image %s docker.io/library/node:22\n'),
    ("printf -v other name", "printf -v other %s docker.io/library/node:22\n"),
    ("local nameref image override", "local -n ref=image; ref=docker.io/library/node:22\n"),
    ("typeset nameref image override", "typeset -n ref=image; ref=docker.io/library/node:22\n"),
    ("readonly nameref", "readonly -n ref=image\n"),
    ("export nameref", "export -n ref=image\n"),
    ("attached local nameref", "local -nref=image\n"),
    ("brace-group sourced override", "{ . ./lib.sh; }\n"),
    ("else source override", "if true; then :; else source ./lib.sh; fi\n"),
    ("else dot override", "if true; then :; else . ./lib.sh; fi\n"),
    ("case source override", "case $x in y) source ./lib.sh;; esac\n"),
    ("case dot override", "case $x in y) . ./lib.sh;; esac\n"),
    ("case dot no-space override", "case $x in x). ./lib.sh;; esac\n"),
    ("case quoted dot no-space override", 'case $x in x)"." ./lib.sh;; esac\n'),
    ("case single-quoted dot no-space override", "case $x in x)'.' ./lib.sh;; esac\n"),
    ("builtin source override", "builtin source ./lib.sh\n"),
    ("builtin dot override", "builtin . ./lib.sh\n"),
    ("command source override", "command source ./lib.sh\n"),
    ("quoted source override", '"source" ./lib.sh\n'),
    ("quoted dot override", "'.' ./lib.sh\n"),
    ("backslash dot override", "\\. ./lib.sh\n"),
    ("backslash source override", "\\source ./lib.sh\n"),
    ("backslash eval override", "\\eval image=x\n"),
    ("case backslash dot override", "case $x in x)\\. ./lib.sh;; esac\n"),
    ("dynamic read override", 'read -r "$name" <<<docker.io/library/node:22\n'),
    ("dynamic declare override", 'declare "$name=docker.io/library/node:22"\n'),
    ("dynamic local override", 'local "$name"\n'),
    ("dynamic export override", 'export "$name=docker.io/library/node:22"\n'),
    ("dynamic readonly override", 'readonly "$name"\n'),
    ("dynamic typeset override", 'typeset "$name"\n'),
    ("dynamic unset", 'unset "$name"\n'),
    ("dynamic getopts override", 'getopts "ab" "$name"\n'),
    ("dynamic mapfile override", 'mapfile -t "$name" <file\n'),
    ("dynamic readarray override", 'readarray -t "$name" <file\n'),
    ("read other name", "read -r other <<<docker.io/library/node:22\n"),
    ("unset other name", "unset other\n"),
    ("getopts other name", 'getopts "ab" other\n'),
    ("mapfile other name", "mapfile -t other <file\n"),
    ("continued dynamic declare", 'declare \\\n "$name"\n'),
    ("continued local nameref", "local \\\n -n ref=image\n"),
    ("continued printf -v", 'printf \\\n -v "image" %s x\n'),
    ("continued for image override", "for \\\n image in x; do :; done\n"),
    ("continued for tab image override", "for \\\n\timage in x; do :; done\n"),
    ("continued select image override", "select \\\n image in x; do :; done\n"),
):
    ui = UI_A11Y + override
    rc, docker, quad, compose, ui_a11y = run_fix(LATEST, ui_a11y=ui)
    check(f"{label} fails", rc == 1, f"rc={rc}")
    check(
        f"{label} write-free",
        docker == DOCKERFILE
        and quad == QUADLET
        and compose == COMPOSE_ENV
        and ui_a11y == ui,
    )

# Non-assignment mentions of the variable pass: comparisons,
# expansions, a --image flag, a longer variable name and a
# full-line comment naming an assignment pin nothing.
rc, docker, quad, compose, ui_a11y = run_fix(
    LATEST,
    ui_a11y=UI_A11Y
    + 'test "$image" = "pinned"\n'
    + "[[ $image == docker.io/* ]]\n"
    + 'echo "$image"\n'
    + "true --image=docker.io/library/node:22 ximage=other\n"
    + '# image="docker.io/library/node:22"\n'
    + "printf '%s\\n' \"$image\"\n"
    + 'local version="$(node --version)"\n'
    + "export OTHER=1\n"
    + "declare -r other=1\n"
    + 'echo "read-only source.sh" ./lib.sh *.html\n'
    + "case $x in *.) echo dot;; esac\n",
)
check("non-assignment image mentions pass", rc == 0, f"rc={rc}")

rc, docker, quad, compose, ui_a11y = run_fix(LATEST, ui_a11y=None)
check("missing ui-a11y script fails", rc == 1 and ui_a11y is None, f"rc={rc}")
check(
    "missing ui-a11y script write-free",
    docker == DOCKERFILE and quad == QUADLET and compose == COMPOSE_ENV,
)

# A trailing comment on the canonical image line still bumps,
# comment kept; a digest named only in a comment is no pin.
commented_ui = UI_A11Y.rstrip("\n") + " # pinned node\n"
rc, docker, quad, compose, ui_a11y = run_fix(LATEST, ui_a11y=commented_ui)
check("commented ui-a11y rc", rc == 0, f"rc={rc}")
check(
    "commented ui-a11y bumped, comment kept",
    "@sha256:" + "c" * 64 + '" # pinned node' in ui_a11y,
)
rc, docker, quad, compose, ui_a11y = run_fix(
    LATEST,
    ui_a11y=UI_A11Y + "# retired: node@sha256:" + "e" * 64 + "\n",
    extra_files={
        "scripts/notes.sh": "# see node@sha256:" + "e" * 64 + "\n",
        ".github/workflows/ci.yml": "# see node@sha256:" + "e" * 64 + "\n",
        "docs/notes.md": "# retired sha256:" + "e" * 64 + "\n",
    },
)
check("comment-only digests pass", rc == 0, f"rc={rc}")

# A digest pin in any other home has no registry check and
# fails closed: nested/extensionless/.bash scripts, workflow
# scripts and YAML (container:/docker://), compose and
# quadlet units, production source and docs alike. The bare
# sha256:<digest> spelling without `@` is the same pin
# interpolated into an image reference and fails the same
# way. Only test fixtures and generated/vendor trees are
# excluded, pinned below.
digest_ref = "docker.io/library/node:22@sha256:" + "e" * 64
for name, content in (
    ("scripts/other.sh", f'image="{digest_ref}"\n'),
    ("scripts/other.py", f'image = "{digest_ref}"\n'),
    ("scripts/other.bash", f'image="{digest_ref}"\n'),
    ("scripts/other", f'image="{digest_ref}"\n'),
    ("scripts/nested/other.sh", f'image="{digest_ref}"\n'),
    ("scripts/nested/tool.zsh", f'image="{digest_ref}"\n'),
    (".github/workflows/other.sh", f'image="{digest_ref}"\n'),
    (".github/workflows/nested/other.bash", f'image="{digest_ref}"\n'),
    (
        ".github/workflows/ci.yml",
        f"jobs:\n  gate:\n    container: {digest_ref}\n",
    ),
    (
        ".github/workflows/ci.yaml",
        f"jobs:\n  gate:\n    steps:\n      - uses: docker://{digest_ref}\n",
    ),
    (
        "contrib/compose/compose.yaml",
        f"services:\n  node:\n    image: {digest_ref}\n",
    ),
    (
        "contrib/quadlet/freshcrab.container",
        f"[Container]\nImage={digest_ref}\n",
    ),
    ("src/prod.rs", f'const NODE: &str = "{digest_ref}";\n'),
    ("docs/install.md", f"podman pull {digest_ref}\n"),
    (
        "scripts/other-sha512.sh",
        'image="docker.io/library/node:22@sha512:' + "e" * 128 + '"\n',
    ),
    ("scripts/bare-digest.sh", 'digest="sha256:' + "e" * 64 + '"\n'),
    ("docs/bare-digest.md", "pin sha256:" + "e" * 64 + "\n"),
    (
        ".github/workflows/bare.yml",
        "env:\n  NODE_DIGEST: sha256:" + "e" * 64 + "\n",
    ),
    ("src/bare.rs", 'const DIGEST: &str = "sha256:' + "e" * 64 + '";\n'),
    ("scripts/bare-sha512.sh", 'digest="sha512:' + "e" * 128 + '"\n'),
):
    rc, docker, quad, compose, ui_a11y = run_fix(
        LATEST, extra_files={name: content}
    )
    check(f"unchecked digest in {name} fails", rc == 1, f"rc={rc}")
    check(
        f"unchecked digest in {name} write-free",
        docker == DOCKERFILE
        and quad == QUADLET
        and compose == COMPOSE_ENV
        and ui_a11y == UI_A11Y,
    )
# A digest beside the checked version pins, or in a
# containerfile outside its FROM lines, is likewise
# unchecked and fails.
rc, docker, quad, compose, ui_a11y = run_fix(
    LATEST, compose=COMPOSE_ENV + f"NODE_IMAGE={digest_ref}\n"
)
check("unchecked digest in compose env fails", rc == 1, f"rc={rc}")
rc, docker, quad, compose, ui_a11y = run_fix(
    LATEST, compose=COMPOSE_ENV + "NODE_DIGEST=sha256:" + "e" * 64 + "\n"
)
check("bare digest in compose env fails", rc == 1, f"rc={rc}")
check(
    "bare digest in compose env write-free",
    docker == DOCKERFILE
    and quad == QUADLET
    and compose == COMPOSE_ENV + "NODE_DIGEST=sha256:" + "e" * 64 + "\n"
    and ui_a11y == UI_A11Y,
)
for label, dockerfile, quadlet in (
    (
        "dockerfile non-FROM digest",
        DOCKERFILE + f"ARG NODE_IMAGE={digest_ref}\n",
        QUADLET,
    ),
    (
        "quadlet non-FROM digest",
        DOCKERFILE,
        QUADLET + f"ARG NODE_IMAGE={digest_ref}\n",
    ),
    (
        "dockerfile bare digest",
        DOCKERFILE + "ARG NODE_DIGEST=sha256:" + "e" * 64 + "\n",
        QUADLET,
    ),
    (
        "quadlet bare digest",
        DOCKERFILE,
        QUADLET + "ARG NODE_DIGEST=sha256:" + "e" * 64 + "\n",
    ),
):
    rc, docker, quad, compose, ui_a11y = run_fix(
        LATEST, dockerfile=dockerfile, quadlet=quadlet
    )
    check(f"{label} fails", rc == 1, f"rc={rc}")
    check(
        f"{label} write-free",
        docker == dockerfile
        and quad == quadlet
        and compose == COMPOSE_ENV
        and ui_a11y == UI_A11Y,
    )
# The named exclusions pass: synthetic digests in test
# homes and generated/vendor trees pin nothing.
rc, docker, quad, compose, ui_a11y = run_fix(
    LATEST,
    extra_files={
        "scripts/other-test.sh": f'image="{digest_ref}"\n',
        "scripts/nested/other_test.py": f'image = "{digest_ref}"\n',
        ".github/workflows/branch-lease-test.sh": f'image="{digest_ref}"\n',
        "tests/fixture.sh": f'image="{digest_ref}"\n',
        "src/api/tests.rs": f'const NODE: &str = "{digest_ref}";\n',
        "crates/freshcrab-ui/tests/webui.rs": f'const NODE: &str = "{digest_ref}";\n',
        "target/debug/build/output.txt": f"{digest_ref}\n",
        "tools/ui-a11y/node_modules/pkg/index.js": f'"{digest_ref}"\n',
        "scripts/__pycache__/other.cpython-315.pyc": f"{digest_ref}\n",
        "tests/bare-digest.sh": 'digest="sha256:' + "e" * 64 + '"\n',
        "scripts/bare-test.sh": 'digest="sha256:' + "e" * 64 + '"\n',
        "target/bare.txt": "sha256:" + "e" * 64 + "\n",
        "tools/ui-a11y/node_modules/pkg/bare.js": '"sha256:' + "e" * 64 + '"\n',
    },
)
check("synthetic digests in test/generated homes pass", rc == 0, f"rc={rc}")

# A symlinked directory or a non-regular file is named,
# never silently skipped (or read, which would block).
import os

with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    (root / "real").mkdir()
    (root / "real/other.sh").write_text(f'image="{digest_ref}"\n')
    (root / "linked").symlink_to(root / "real", target_is_directory=True)
    os.mkfifo(root / "pipe")
    found = list(pins.unchecked_digest_files(root, set()))
    check(
        "symlinked dir and fifo fail closed",
        sorted(str(path) for path, _, _ in found)
        == ["linked", "pipe", "real/other.sh"]
        and all(
            (digest is None) == (error is not None)
            for _, digest, error in found
        ),
        f"found={found}",
    )

# Check mode fails on a stale ui-a11y node digest alone:
# every other pin sits at its registry latest (rpmcrab
# included, not ahead), the all-current control passes,
# and moving only the node digest fails. A malformed
# registry node digest is never pinned verbatim.
isolated = dict(current, rpmcrab="0.4.7")
rc, docker, quad, compose, ui_a11y = run_fix(isolated, mode=())
check("check mode all-current passes", rc == 0, f"rc={rc}")
rc, docker, quad, compose, ui_a11y = run_fix(
    dict(isolated, node_digest="sha256:" + "c" * 64), mode=()
)
check("check mode stale node digest fails", rc == 1, f"rc={rc}")
check(
    "check mode stale node digest write-free",
    docker == DOCKERFILE
    and quad == QUADLET
    and compose == COMPOSE_ENV
    and ui_a11y == UI_A11Y,
)
rc, docker, quad, compose, ui_a11y = run_fix(
    dict(LATEST, node_digest="garbage")
)
check("malformed node digest fails", rc == 1, f"rc={rc}")
check(
    "malformed node digest write-free",
    docker == DOCKERFILE
    and quad == QUADLET
    and compose == COMPOSE_ENV
    and ui_a11y == UI_A11Y,
)

check("bad argv", pins.main(["--bogus"]) == 2)

if FAILURES:
    print(f"\n{len(FAILURES)} failure(s): {', '.join(FAILURES)}", file=sys.stderr)
    sys.exit(1)
print("\nall check-tool-pins tests passed")
