#!/usr/bin/env python3
"""Every stored setting is classified: on the scale, in the browser, both, or
internal state (check.sh rule 16).

The list is tools/settings_sides.tsv. The check holds src/ to it:

  - every NVS key the firmware reads or writes by name has a row: a literal in
    a prefsGet*/prefsPut*/... call, a named constant used there, or an id of
    the settings registry. A new setting therefore cannot slip in on one side
    without someone writing down where the other side is, or why there is none;
  - every row's key still occurs in src/ as a string, so the list cannot keep
    settings that are gone;
  - a "both" row names a place on each side, and every place exists: the file,
    the text it is said to hold, or the registry row;
  - a row on one side only, and an internal one, says why.

Blind spots: the first check sees a key only as a literal or a named constant
right inside a prefs call, or as a registry id. It does not see keys built at
run time (the drying table per material, the backend profile slots, the label
layout, the saved networks), keys passed in a struct field or an array
(tag_read_mode.cpp, spool_options_popup.cpp), or keys handed to a wrapper of
the file's own (saveBool() in display_screen.cpp). Those keys have their rows
by hand; a new one of that kind needs its row added by hand too. A "registry"
place proves the row exists, not that its sides (SIDES_DEVICE) match the
list, and a place without ":text" proves only the file.

    python3 scripts/check_settings_sides.py [--selftest]
"""
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MANIFEST = os.path.join(ROOT, "tools", "settings_sides.tsv")
REGISTRY = "services/settings_registry.cpp"
SIDES = ("both", "device", "web", "internal")

PREFS_CALL = re.compile(r'prefs(?:Get|Put|Remove|Has)[A-Za-z]*\(\s*([^,)]+)')
CONST_DEFINE = re.compile(r'#define\s+([A-Z_][A-Z0-9_]*)\s+"([a-z0-9_]+)"')
CONST_ASSIGN = re.compile(r'\b([A-Za-z_]\w*)\s*(?:\[\])?\s*=\s*"([a-z0-9_]+)"\s*;')
REGISTRY_ID = re.compile(r'^\s*\{\s*"([a-z0-9_]+)",\s*SET_', re.M)


def read_sources(src_dir):
    """Every .cpp and .h under src_dir, by path relative to it."""
    out = {}
    for d, _, files in os.walk(src_dir):
        for f in files:
            if f.endswith((".cpp", ".h")):
                p = os.path.join(d, f)
                with open(p, encoding="utf-8", errors="replace") as fh:
                    out[os.path.relpath(p, src_dir)] = fh.read()
    return out


def parse_manifest(text):
    """Rows as dicts, and the problems found in the list itself."""
    rows, problems, seen = {}, [], set()
    for n, line in enumerate(text.splitlines(), 1):
        if not line.strip() or line.startswith("#") or line.startswith("key\t"):
            continue
        cells = line.split("\t") + [""] * 5
        key, side, dev, web, why = (c.strip() for c in cells[:5])
        if key in seen:
            problems.append("line %d: %s is listed twice" % (n, key))
        seen.add(key)
        if side not in SIDES:
            problems.append("line %d: %s has side '%s', not one of %s" % (n, key, side, "|".join(SIDES)))
        if side != "both" and not why:
            problems.append("line %d: %s is %s, but says not why" % (n, key, side))
        rows[key] = {"side": side, "device": dev, "web": web, "line": n}
    return rows, problems


def keys_in_use(sources):
    """The keys src/ names: in prefs calls, directly or through a constant, and the registry ids."""
    consts = {}
    for text in sources.values():
        for m in CONST_DEFINE.finditer(text):
            consts[m.group(1)] = m.group(2)
        for m in CONST_ASSIGN.finditer(text):
            consts.setdefault(m.group(1), m.group(2))
    keys = {}
    for path, text in sources.items():
        for m in PREFS_CALL.finditer(text):
            arg = m.group(1).strip()
            key = arg.strip('"') if arg.startswith('"') else consts.get(arg)
            if key and re.fullmatch(r"[a-z0-9_]+", key):
                keys.setdefault(key, path)
    for key in REGISTRY_ID.findall(sources.get(REGISTRY, "")):
        keys.setdefault(key, REGISTRY)
    return keys


def check_place(key, which, ref, sources):
    """None when the place named for one side exists, otherwise what is wrong."""
    if ref == "registry":
        if key in REGISTRY_ID.findall(sources.get(REGISTRY, "")):
            return None
        return "%s: %s says registry, but %s has no row '%s'" % (key, which, REGISTRY, key)
    path, _, needle = ref.partition(":")
    if path not in sources:
        return "%s: %s names src/%s, which does not exist" % (key, which, path)
    if needle and needle not in sources[path]:
        return "%s: %s names '%s' in src/%s, which it does not hold" % (key, which, needle, path)
    return None


def check_rows(rows, sources):
    """The rows against src/: still in use, and every place they name real."""
    problems = []
    for key, r in sorted(rows.items()):
        if not any('"%s"' % key in t for t in sources.values()):
            problems.append("%s: listed, but src/ no longer names it" % key)
        places = []
        if r["side"] in ("both", "device"):
            places.append(("device", r["device"]))
        if r["side"] in ("both", "web"):
            places.append(("web", r["web"]))
        for which, ref in places:
            if not ref or ref == "-":
                problems.append("%s: %s, but no %s place named" % (key, r["side"], which))
                continue
            p = check_place(key, which, ref, sources)
            if p:
                problems.append(p)
    return problems


def run(manifest_text, sources):
    rows, problems = parse_manifest(manifest_text)
    for key, path in sorted(keys_in_use(sources).items()):
        if key not in rows:
            problems.append("%s: used in src/%s, but not in tools/settings_sides.tsv" % (key, path))
    problems += check_rows(rows, sources)
    return rows, problems


def selftest():
    src = {
        "ui/a.cpp": 'prefsPutBool("both_k", v); prefsPutBool(K_DEV, v);\n#define K_DEV "dev_k"\n',
        "web/b.cpp": 'srv.on("/api/x"); prefsGetBool("both_k", 0); prefsGetBool("new_k", 0);',
        REGISTRY: '{ "reg_k", SET_BOOL,',
    }
    good = ("both_k\tboth\tui/a.cpp\tweb/b.cpp:/api/x\n"
            "dev_k\tdevice\tui/a.cpp\t-\twhy\n"
            "reg_k\tboth\tregistry\tregistry\n"
            "new_k\tinternal\t-\t-\tstate\n")
    _, p = run(good, src)
    assert p == [], p
    _, p = run(good.replace("new_k\tinternal\t-\t-\tstate\n", ""), src)
    assert any("new_k: used" in x for x in p), p
    _, p = run(good.replace("dev_k\tdevice\tui/a.cpp\t-\twhy", "dev_k\tdevice\tui/a.cpp\t-\t"), src)
    assert any("says not why" in x for x in p), p
    _, p = run(good.replace("/api/x", "/api/y"), src)
    assert any("does not hold" in x for x in p), p
    _, p = run(good + "gone_k\tinternal\t-\t-\tx\n", src)
    assert any("gone_k: listed" in x for x in p), p
    _, p = run(good.replace("reg_k\tboth", "reg_k\tbouth"), src)
    assert any("not one of" in x for x in p), p
    _, p = run(good.replace("registry\tregistry", "ui/zz.cpp\tregistry"), src)
    assert any("does not exist" in x for x in p), p
    print("selftest ok")


def main():
    if "--selftest" in sys.argv:
        selftest()
        return 0
    with open(MANIFEST, encoding="utf-8") as fh:
        rows, problems = run(fh.read(), read_sources(os.path.join(ROOT, "src")))
    for p in problems:
        print(p)
    counts = {s: sum(1 for r in rows.values() if r["side"] == s) for s in SIDES}
    print("%d both, %d scale only, %d browser only, %d internal"
          % (counts["both"], counts["device"], counts["web"], counts["internal"]))
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
