#!/usr/bin/env python3
"""Holds the ESP-IDF component versions together.

1. Every pin in idf_constraints.txt (name==version) has the same version in
   dependencies.lock. Always checked.
2. Every component the last build placed in managed_components/ has the
   version dependencies.lock names. Checked once something was built; a
   rebuild of the IDF libraries resolves anew and can drift without a word in
   the build log (the manager only speaks when cmake fails).

A pinned component that differs fails; any other built component that differs
from the lock is drift worth a warning, not a refusal: only the pins hold a
version, so an upstream release of an unpinned component must not stop a
release build (06.12.2026).

The builder deletes dependencies.lock after rebuilding the IDF libraries; the
committed one is read then. Exit 0 all agree, 1 a pin differs, 2 nothing built
yet (rule 1 still passed), 3 only unpinned components drifted.
"""
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LOCK = ROOT / "dependencies.lock"
CONSTRAINTS = ROOT / "idf_constraints.txt"
MANAGED = ROOT / "managed_components"

EXIT_OK, EXIT_MISMATCH, EXIT_NOT_BUILT, EXIT_DRIFT = 0, 1, 2, 3


def lock_text():
    if LOCK.is_file():
        return LOCK.read_text(encoding="utf-8")
    out = subprocess.run(["git", "show", "HEAD:dependencies.lock"], cwd=ROOT,
                         capture_output=True, text=True, check=True)
    return out.stdout


def locked_versions(text):
    """name -> version from the lock's dependencies block."""
    versions = {}
    name = None
    for line in text.splitlines():
        m = re.match(r"^  ([\w.\-]+/[\w.\-]+|idf):$", line)
        if m:
            name = m.group(1)
            continue
        m = re.match(r"^    version: '?([^'\s]+)'?$", line)
        if m and name:
            versions[name] = m.group(1)
            name = None
    return versions


def pinned_versions():
    pins = {}
    for raw in CONSTRAINTS.read_text(encoding="utf-8").splitlines():
        line = raw.split("#")[0].strip()
        if not line:
            continue
        m = re.match(r"^([\w.\-]+/[\w.\-]+)==([\w.~+\-]+)$", line)
        if not m:
            raise SystemExit(f"idf_constraints.txt: not name==version: {raw!r}")
        pins[m.group(1)] = m.group(2)
    return pins


def built_version(component_dir):
    manifest = component_dir / "idf_component.yml"
    if not manifest.is_file():
        return None
    m = re.search(r"^version: *['\"]?([^'\"\s]+)", manifest.read_text(encoding="utf-8"), re.M)
    return m.group(1) if m else None


def main():
    locked = locked_versions(lock_text())
    pins = pinned_versions()
    problems = []
    drift = []
    for name, version in pins.items():
        if locked.get(name) != version:
            problems.append(f"{name}: idf_constraints.txt {version}, dependencies.lock {locked.get(name)}")

    if not MANAGED.is_dir():
        for p in problems:
            print(p)
        if problems:
            return EXIT_MISMATCH
        print("pins agree with dependencies.lock; managed_components/ missing, build once")
        return EXIT_NOT_BUILT

    checked = 0
    for component_dir in sorted(MANAGED.iterdir()):
        name = component_dir.name.replace("__", "/", 1)
        built = built_version(component_dir)
        # A git source (fb_gfx) carries no version in its manifest.
        if name not in locked or built is None:
            continue
        checked += 1
        if built != locked[name]:
            line = f"{name}: built {built}, dependencies.lock {locked[name]}"
            (problems if name in pins else drift).append(line)
    for p in problems + drift:
        print(p)
    if problems:
        return EXIT_MISMATCH
    if drift:
        print(f"pins agree; {len(drift)} unpinned component(s) drifted from dependencies.lock")
        return EXIT_DRIFT
    print(f"{checked} built components match dependencies.lock, pins agree")
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
