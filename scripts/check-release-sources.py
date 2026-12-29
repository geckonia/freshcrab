#!/usr/bin/env python3
"""Refuse a tag release while a temporary dependency source is active.

`cargo package` strips patch sections and git/path sources from
the published manifest, so a crate published with one active
requires a registry version that may not exist, and registry
versions are immutable. The manifests are parsed as TOML, so
every spelling counts: table-form and multi-line dependencies,
renamed dependencies, workspace dependencies, and dotted-key or
inline patch tables. Any patch or replace section, any git
dependency, any path dependency without a version in a
publishable manifest, and any alternative-registry dependency
refuse. A path dependency in a `publish = false` workspace
member is the workspace's own wiring and passes only while it
resolves inside the workspace to the package it names; the
self-referential path dev-dependency packaging strips passes
the same way. A Cargo.lock source other than crates.io, and a
source replacement, alternative default registry, or named
registry in .cargo/config refuse too: each makes the release
build resolve code the published manifest does not name. A
manifest this parser cannot read refuses as well, so a spelling
only a newer TOML accepts still fails closed.

Run from the repository root: python3 scripts/check-release-sources.py
"""

import glob
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEP_TABLES = ("dependencies", "dev-dependencies", "build-dependencies")


def display(path):
    try:
        return str(path.relative_to(ROOT))
    except ValueError:
        return str(path)


def load_toml(path, problems):
    try:
        with path.open("rb") as handle:
            return tomllib.load(handle)
    except (OSError, tomllib.TOMLDecodeError) as error:
        problems.append(f"{display(path)}: unreadable manifest: {error}")
        return None


def workspace_manifests(root_manifest, problems):
    """The root manifest plus every workspace member manifest."""
    paths = [ROOT / "Cargo.toml"]
    workspace = root_manifest.get("workspace", {})
    if not isinstance(workspace, dict):
        problems.append("Cargo.toml: [workspace] is not a table")
        return paths
    members = workspace.get("members", [])
    exclude = workspace.get("exclude", [])
    if not isinstance(members, list) or not isinstance(exclude, list):
        problems.append("Cargo.toml: workspace members/exclude is not a list")
        return paths
    excluded = {(ROOT / entry).resolve() for entry in exclude if isinstance(entry, str)}
    for entry in members:
        if not isinstance(entry, str):
            problems.append(f"Cargo.toml: workspace member {entry!r} is not a path")
            continue
        for match in sorted(glob.glob(entry, root_dir=ROOT)):
            member = (ROOT / match).resolve()
            if member in excluded or member == ROOT.resolve():
                continue
            manifest = member / "Cargo.toml"
            if not manifest.is_file():
                # A glob member matching a file or a directory
                # without a manifest is not a package; cargo
                # skips it. An explicit member without one is
                # a broken workspace and refuses.
                if not glob.has_magic(entry):
                    problems.append(
                        f"Cargo.toml: workspace member {match} has no Cargo.toml"
                    )
                continue
            if manifest not in paths:
                paths.append(manifest)
    return paths


def dependency_tables(manifest, rel, problems):
    """(label, table) for every dependency table in a manifest.

    A dependency table of the wrong shape refuses instead of
    reading as no dependencies.
    """
    for name in DEP_TABLES:
        table = manifest.get(name)
        if table is None:
            continue
        if isinstance(table, dict):
            yield name, table
        else:
            problems.append(f"{rel}: [{name}] is not a table")
    target = manifest.get("target")
    if target is not None and not isinstance(target, dict):
        problems.append(f"{rel}: [target] is not a table")
    if isinstance(target, dict):
        for cfg, tables in target.items():
            if not isinstance(tables, dict):
                problems.append(f"{rel}: [target.{cfg}] is not a table")
                continue
            for name in DEP_TABLES:
                table = tables.get(name)
                if table is None:
                    continue
                if isinstance(table, dict):
                    yield f"target.{cfg}.{name}", table
                else:
                    problems.append(f"{rel}: [target.{cfg}.{name}] is not a table")
    workspace = manifest.get("workspace")
    if isinstance(workspace, dict):
        table = workspace.get("dependencies")
        if table is None:
            return
        if isinstance(table, dict):
            yield "workspace.dependencies", table
        else:
            problems.append(f"{rel}: [workspace.dependencies] is not a table")


def check_dependency(label, name, spec, publishable, dev, manifest_dir, own_name, problems):
    where = f"{label}: dependency {name}"
    if isinstance(spec, str):
        if not spec.strip():
            problems.append(f"{where} has an empty version")
        return
    if not isinstance(spec, dict):
        problems.append(f"{where} is not a version string or table")
        return
    if "git" in spec:
        problems.append(f"{where} is git-sourced; restore the registry dependency")
        return
    if "registry" in spec or "registry-index" in spec:
        problems.append(f"{where} names an alternative registry")
        return
    if spec.get("workspace") is True:
        # Judged in [workspace.dependencies] itself; an inheriting
        # entry with its own source keys is not a shape cargo
        # accepts beside workspace = true, so refuse it here.
        if "path" in spec or "version" in spec:
            problems.append(f"{where} combines workspace = true with a source")
        return
    if "path" in spec:
        if isinstance(spec.get("version"), str) and spec["version"].strip():
            return
        package = spec.get("package", name)
        target = (manifest_dir / str(spec["path"])).resolve()
        inside = target == ROOT.resolve() or ROOT.resolve() in target.parents
        # The workspace's own wiring: a publish = false member
        # depending on a workspace package by path, and the
        # self-referential dev-dependency packaging strips.
        if inside and (not publishable or (dev and package == own_name and target == manifest_dir.resolve())):
            target_manifest = target / "Cargo.toml"
            target_name = None
            if target_manifest.is_file():
                try:
                    with target_manifest.open("rb") as handle:
                        target_name = tomllib.load(handle).get("package", {}).get("name")
                except (OSError, tomllib.TOMLDecodeError):
                    target_name = None
            if target_name == package:
                return
        problems.append(f"{where} is a path dependency without a version")
        return
    if not (isinstance(spec.get("version"), str) and spec["version"].strip()):
        problems.append(f"{where} carries no version, path, or workspace inheritance")


def check_manifest(path, problems):
    manifest = load_toml(path, problems)
    if manifest is None:
        return
    rel = display(path)
    for section in ("patch", "replace"):
        if section in manifest:
            problems.append(f"{rel}: [{section}] section is active; remove it before tagging")
    package = manifest.get("package", {})
    publishable = not (isinstance(package, dict) and package.get("publish") is False)
    own_name = package.get("name") if isinstance(package, dict) else None
    for label, table in dependency_tables(manifest, rel, problems):
        dev = label.endswith("dev-dependencies")
        # Workspace dependencies feed publishable members, so
        # they are judged publishable wherever they are declared.
        table_publishable = publishable or label == "workspace.dependencies"
        for name, spec in table.items():
            check_dependency(
                f"{rel} [{label}]", name, spec, table_publishable, dev,
                path.parent, own_name, problems,
            )


def check_lockfile(problems):
    lock = ROOT / "Cargo.lock"
    if not lock.is_file():
        problems.append("Cargo.lock: missing; the release build is --locked")
        return
    data = load_toml(lock, problems)
    if data is None:
        return
    # Only crates.io sources name code the published manifest
    # can resolve; git and alternative-registry sources refuse.
    crates_io = {
        "registry+https://github.com/rust-lang/crates.io-index",
        "sparse+https://index.crates.io/",
    }
    packages = data.get("package", [])
    if not isinstance(packages, list):
        problems.append("Cargo.lock: [[package]] is not a list")
        return
    for package in packages:
        if not isinstance(package, dict):
            problems.append("Cargo.lock: a [[package]] entry is not a table")
            continue
        source = package.get("source")
        if source is not None and not (isinstance(source, str) and source in crates_io):
            problems.append(
                f"Cargo.lock: package {package.get('name', '?')} "
                f"resolves from {source!r}, not crates.io"
            )


def check_cargo_config(problems):
    for name in ("config.toml", "config"):
        path = ROOT / ".cargo" / name
        if not path.is_file():
            continue
        config = load_toml(path, problems)
        if config is None:
            continue
        source = config.get("source")
        if source is not None and not isinstance(source, dict):
            problems.append(f".cargo/{name}: [source] is not a table")
        if isinstance(source, dict):
            for registry, table in source.items():
                if not isinstance(table, dict):
                    problems.append(
                        f".cargo/{name}: [source.{registry}] is not a table"
                    )
                elif "replace-with" in table:
                    problems.append(
                        f".cargo/{name}: source {registry} is replaced; "
                        "remove the source replacement before tagging"
                    )
        registry = config.get("registry")
        if registry is not None and not isinstance(registry, dict):
            problems.append(f".cargo/{name}: [registry] is not a table")
        if isinstance(registry, dict):
            default = registry.get("default")
            if default is not None and default != "crates-io":
                problems.append(
                    f".cargo/{name}: default registry is {default!r}; "
                    "restore crates.io before tagging"
                )
        registries = config.get("registries")
        if registries is not None and not isinstance(registries, dict):
            problems.append(f".cargo/{name}: [registries] is not a table")
        if isinstance(registries, dict):
            for named in registries:
                kind = "registry" if named == "crates-io" else "alternative registry"
                problems.append(
                    f".cargo/{name}: {kind} {named} is "
                    "configured; remove it before tagging"
                )


def main():
    problems = []
    root_manifest = load_toml(ROOT / "Cargo.toml", problems)
    if root_manifest is not None:
        for path in workspace_manifests(root_manifest, problems):
            check_manifest(path, problems)
    check_lockfile(problems)
    check_cargo_config(problems)
    if problems:
        for problem in problems:
            print(f"::error::{problem}", file=sys.stderr)
        return 1
    print("release sources: registry dependencies only, no patch/git/path source active")
    return 0


if __name__ == "__main__":
    sys.exit(main())
