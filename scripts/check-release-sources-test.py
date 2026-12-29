#!/usr/bin/env python3
"""Tests for scripts/check-release-sources.py.

Each case writes a temp workspace (root manifest, lockfile, and
any member/config files) and points the module's ROOT at it, so
no repo files are touched.

Run: python3 scripts/check-release-sources-test.py
"""

import importlib.util
import tempfile
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent / "check-release-sources.py"
spec = importlib.util.spec_from_file_location("check_release_sources", SCRIPT)
guard = importlib.util.module_from_spec(spec)
spec.loader.exec_module(guard)

FAILURES = []


def check(name, condition, detail=""):
    if condition:
        print(f"ok: {name}")
    else:
        FAILURES.append(name)
        print(f"FAIL: {name} {detail}")


CLEAN = """\
[workspace]
members = ["crates/member"]

[package]
name = "freshcrab"
version = "9.9.9"

[dependencies]
geectl = "0.5.7"
renamed = { package = "serde", version = "1" }
versioned-path = { path = "../elsewhere", version = "1" }

[dev-dependencies]
freshcrab = { path = ".", features = ["test-support"] }
"""

MEMBER = """\
[package]
name = "member"
version = "9.9.9"
publish = false

[dependencies]
freshcrab = { path = "../.." }
serde = "1"
"""

LOCK = """\
version = 4

[[package]]
name = "freshcrab"
version = "9.9.9"
"""


def run(root_text=CLEAN, member_text=MEMBER, lock_text=LOCK, extra=None):
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "Cargo.toml").write_text(root_text)
        (root / "Cargo.lock").write_text(lock_text)
        member = root / "crates" / "member"
        member.mkdir(parents=True)
        (member / "Cargo.toml").write_text(member_text)
        for rel, text in (extra or {}).items():
            path = root / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
        guard.ROOT = root
        problems = []
        manifest = guard.load_toml(root / "Cargo.toml", problems)
        paths = guard.workspace_manifests(manifest, problems) if manifest else []
        for path in paths:
            guard.check_manifest(path, problems)
        guard.check_lockfile(problems)
        guard.check_cargo_config(problems)
        return problems


check("clean workspace passes", run() == [], run())

BYPASSES = {
    "table-form git": '[dependencies.geectl]\ngit = "https://example.invalid/geectl"\n',
    "multi-line inline git": '[dependencies]\ngeectl = {\n  git = "https://example.invalid/geectl",\n}\n',
    "renamed git": '[dependencies]\ngeectl-lib = { package = "geectl", git = "https://example.invalid/geectl" }\n',
    "dotted patch": 'patch.crates-io.geectl = { git = "https://example.invalid/geectl" }\n',
    "inline patch": '[patch]\ncrates-io = { geectl = { git = "https://example.invalid/geectl" } }\n',
    "patch section": '[patch.crates-io]\ngeectl = { path = "../geectl" }\n',
    "other dependency git": '[dependencies]\nserde = { git = "https://example.invalid/serde" }\n',
    "unversioned path": '[dependencies]\ngeectl = { path = "../geectl" }\n',
    "target git": "[target.'cfg(unix)'.dependencies]\ngeectl = { git = \"https://example.invalid/geectl\" }\n",
    "build git": '[build-dependencies]\ngeectl = { git = "https://example.invalid/geectl" }\n',
    "dev git": '[dev-dependencies]\ngeectl = { git = "https://example.invalid/geectl" }\n',
    "alternative registry": '[dependencies]\ngeectl = { version = "0.5.7", registry = "elsewhere" }\n',
    "no version": '[dependencies]\ngeectl = { features = ["x"] }\n',
}
for name, fragment in BYPASSES.items():
    # A dotted patch key is a top-level key, so it precedes the
    # first section header; every other spelling is a section.
    if name == "dotted patch":
        root_text = fragment + '[package]\nname = "freshcrab"\nversion = "9.9.9"\n'
    else:
        root_text = '[package]\nname = "freshcrab"\nversion = "9.9.9"\n\n' + fragment
    check(name, run(root_text=root_text) != [], run(root_text=root_text))

workspace_git = """\
[workspace]
members = ["crates/member"]

[workspace.dependencies]
geectl = { git = "https://example.invalid/geectl" }

[package]
name = "freshcrab"
version = "9.9.9"

[dependencies]
geectl.workspace = true
"""
check("workspace dependency git", run(root_text=workspace_git) != [])

workspace_path = workspace_git.replace(
    'geectl = { git = "https://example.invalid/geectl" }',
    'geectl = { path = "../geectl" }',
)
check("workspace dependency unversioned path", run(root_text=workspace_path) != [])

member_git = MEMBER.replace(
    'serde = "1"', 'serde = { git = "https://example.invalid/serde" }'
)
check("member git", run(member_text=member_git) != [])

member_external_path = MEMBER.replace(
    'freshcrab = { path = "../.." }', 'freshcrab = { path = "../../../elsewhere" }'
)
check("member external path", run(member_text=member_external_path) != [])

member_wrong_package = MEMBER.replace(
    'freshcrab = { path = "../.." }',
    'other = { package = "other", path = "../.." }',
)
check("member path naming another package", run(member_text=member_wrong_package) != [])

git_lock = LOCK + """
[[package]]
name = "geectl"
version = "0.5.7"
source = "git+https://example.invalid/geectl#abc"
"""
check("lockfile git source", run(lock_text=git_lock) != [])

config = '[source.crates-io]\nreplace-with = "vendored"\n\n[source.vendored]\ndirectory = "vendor"\n'
check(
    "cargo config source replacement",
    run(extra={".cargo/config.toml": config}) != [],
)

for name, source in {
    "lockfile sparse alternative registry": "sparse+https://example.invalid/",
    "lockfile registry alternative registry": "registry+https://example.invalid/index",
}.items():
    alt_lock = LOCK + f'''
[[package]]
name = "geectl"
version = "0.5.7"
source = "{source}"
'''
    check(name, run(lock_text=alt_lock) != [])

for name, source in {
    "lockfile crates.io sparse source": "sparse+https://index.crates.io/",
    "lockfile crates.io registry source": "registry+https://github.com/rust-lang/crates.io-index",
}.items():
    crates_lock = LOCK + f'''
[[package]]
name = "geectl"
version = "0.5.7"
source = "{source}"
'''
    check(name, run(lock_text=crates_lock) == [], run(lock_text=crates_lock))


def refuses(name, fragment, **kwargs):
    problems = run(**kwargs)
    check(name, any(fragment in problem for problem in problems), problems)


refuses(
    "cargo config alternative default registry",
    "default registry is 'elsewhere'",
    extra={".cargo/config.toml": '[registry]\ndefault = "elsewhere"\n'},
)
refuses(
    "cargo config named alternative registry",
    "alternative registry elsewhere is configured",
    extra={".cargo/config.toml": '[registries.elsewhere]\nindex = "sparse+https://example.invalid/"\n'},
)
check(
    "cargo config crates-io default registry",
    run(extra={".cargo/config.toml": '[registry]\ndefault = "crates-io"\n'}) == [],
)

# Malformed shapes refuse in isolation: each fixture is valid
# TOML and triggers only the named shape guard, so removing
# that guard turns its case red (the package-entry guard
# removal crashes the suite at that case instead).
refuses(
    "lockfile package is not a list",
    "[[package]] is not a list",
    lock_text='version = 4\npackage = "freshcrab"\n',
)
refuses(
    "lockfile package entry is not a table",
    "a [[package]] entry is not a table",
    lock_text='version = 4\npackage = ["freshcrab"]\n',
)
refuses(
    "cargo config source is not a table",
    "[source] is not a table",
    extra={".cargo/config.toml": 'source = "vendored"\n'},
)
refuses(
    "cargo config source sub-entry is not a table",
    "[source.crates-io] is not a table",
    extra={".cargo/config.toml": '[source]\ncrates-io = "vendored"\n'},
)
refuses(
    "cargo config registry is not a table",
    "[registry] is not a table",
    extra={".cargo/config.toml": 'registry = "elsewhere"\n'},
)
refuses(
    "cargo config registries is not a table",
    "[registries] is not a table",
    extra={".cargo/config.toml": 'registries = "elsewhere"\n'},
)
refuses(
    "cargo config registry default is not a string",
    "default registry is 1",
    extra={".cargo/config.toml": "[registry]\ndefault = 1\n"},
)

check("unparsable manifest", run(root_text="[package\n") != [])
check(
    "dependency table of the wrong shape",
    run(root_text='dependencies = "geectl"\n[package]\nname = "freshcrab"\nversion = "9.9.9"\n') != [],
)
glob_member = CLEAN.replace('members = ["crates/member"]', 'members = ["crates/*"]')
check(
    "glob member skipping a non-package",
    run(root_text=glob_member, extra={"crates/README.md": "not a package\n"}) == [],
)

if FAILURES:
    print(f"{len(FAILURES)} failure(s): {', '.join(FAILURES)}")
    raise SystemExit(1)
print("all release-source guard tests passed")
