#!/usr/bin/env python3
"""Every stored setting is classified: on the scale, in the browser, both, or
internal state (check.sh rule 16).

The list is tools/settings_sides.tsv. The check holds src/ to it:

  - every NVS key the firmware reads or writes has a row. A key is seen as a
    literal in a prefsGet*/prefsPut*/... call, as a named constant used there
    (the file's own first; one defined in two files with different keys is
    an error unless the calling file defines it), as a registry id, as the
    first argument of a wrapper an @wrapper row names, or as a value an @site
    row says its call site takes from a table (TABLE.field, by the field's
    place in the struct). A key built at run time is covered by a pattern
    row, "dry_y_*";
  - every prefs call whose key the script cannot read is listed in an @site
    row of its file, by the expression it passes, and every expression an
    @site row lists is still passed: a new call of that kind fails until
    someone writes down which keys it reaches. A snprintf() in such a file
    that builds a key-shaped prefix ("wk_%c%d") has to be among them;
  - every row's key still occurs in src/ as a string, a pattern's prefix
    too, so the list cannot keep settings that are gone;
  - a "both" row names a place on each side, and every place exists: the
    registry row, or the file and the text it is said to hold. A place
    without ":text" has to name the key itself. A "registry" place in the
    browser needs a registry row the browser shows (not SIDES_DEVICE), and a
    row for the scale only cannot point at a registry switch the browser
    shows anyway;
  - a row on one side only, an internal one and every @ row say why.

Blind spots: an @site row's list of what it reaches is checked against the
tables and formats it names, not against the code's logic - a call that
starts reaching another table goes unseen until its expression changes. A
wrapper's calls are looked for in its own file only. A pattern row covers
every later key with its prefix, so a new key under "px" or "alt_" needs no
row of its own. Whatever passes a key through a call the script cannot read
fails here as an unlisted call until its @site row exists.

    python3 scripts/check_settings_sides.py [--selftest]
"""
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MANIFEST = os.path.join(ROOT, "tools", "settings_sides.tsv")
REGISTRY = "services/settings_registry.cpp"
SIDES = ("both", "device", "web", "internal")
# NVS keys are at most 15 characters.
KEY_SHAPE = re.compile(r"[a-z0-9_]{1,15}")

PREFS_CALL = re.compile(r'\bprefs(?:Get|Put|Remove|Has)[A-Za-z]*\(\s*([^,)]+)')
CONST_DEFINE = re.compile(r'#define\s+([A-Z_][A-Z0-9_]*)\s+"([a-z0-9_]+)"')
CONST_ASSIGN = re.compile(r'\b([A-Za-z_]\w*)\s*(?:\[\])?\s*=\s*"([a-z0-9_]+)"\s*;')
REGISTRY_ROW = re.compile(r'^\s*\{\s*"([a-z0-9_]+)",\s*(SET_\w+)', re.M)
# A parameter list of the store's own functions, not a call.
DECLARATION = re.compile(r'^(?:const\s+)?char\s*\*')
KEY_FORMAT = re.compile(r'\bsnprintf\(\s*[^;]*?"([a-z0-9_]+)%')
COMMENT = re.compile(r'//[^\n]*|/\*.*?\*/', re.S)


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


def norm(expr):
    return re.sub(r"\s+", "", expr)


# --------------------------------------------------------------------------
# The list
# --------------------------------------------------------------------------

def parse_at_row(n, cells, rows, problems):
    """An @site row (path, expressions, what they reach, why) or an @wrapper
    row (path, functions, why)."""
    kind = cells[0]
    if kind == "@site":
        path, what, produces, why = cells[1:5]
    elif kind == "@wrapper":
        path, what, why = cells[1:4]
        produces = ""
    else:
        problems.append("line %d: '%s' is not @site or @wrapper" % (n, kind))
        return
    if not why:
        problems.append("line %d: %s %s says not why" % (n, kind, path))
    items = [norm(x) for x in what.split(",") if x.strip()]
    made = [x.strip() for x in produces.split(",") if x.strip() and x.strip() != "-"]
    rows[kind].setdefault(path, {"what": set(), "produces": [], "line": n})
    rows[kind][path]["what"].update(items)
    rows[kind][path]["produces"] += made


def parse_manifest(text):
    """Key rows, @site and @wrapper rows, and the problems in the list itself."""
    rows = {"keys": {}, "@site": {}, "@wrapper": {}}
    problems = []
    for n, line in enumerate(text.splitlines(), 1):
        if not line.strip() or line.startswith("#") or line.startswith("key\t"):
            continue
        cells = [c.strip() for c in line.split("\t")] + [""] * 5
        if cells[0].startswith("@"):
            parse_at_row(n, cells, rows, problems)
            continue
        key, side, dev, web, why = cells[:5]
        if key in rows["keys"]:
            problems.append("line %d: %s is listed twice" % (n, key))
        if side not in SIDES:
            problems.append("line %d: %s has side '%s', not one of %s" % (n, key, side, "|".join(SIDES)))
        if side != "both" and not why:
            problems.append("line %d: %s is %s, but says not why" % (n, key, side))
        rows["keys"][key] = {"side": side, "device": dev, "web": web, "line": n}
    return rows, problems


def covered(key, keys):
    """Whether a row or a pattern row ("dry_y_*") covers the key."""
    if key in keys:
        return True
    return any(k.endswith("*") and key.startswith(k[:-1]) for k in keys)


# --------------------------------------------------------------------------
# Constants and tables in the sources
# --------------------------------------------------------------------------

def constants(sources):
    """Name -> {path: key} for every #define and assignment of a key-shaped string."""
    consts = {}
    for path, text in sources.items():
        for m in CONST_DEFINE.finditer(text):
            consts.setdefault(m.group(1), {})[path] = m.group(2)
        for m in CONST_ASSIGN.finditer(text):
            consts.setdefault(m.group(1), {}).setdefault(path, m.group(2))
    return consts


def resolve(arg, path, consts):
    """(key, problem): a literal, the file's own constant, or one all files
    agree on. Another file's only by an upper-case name: a lower-case one is
    a local variable there, and the same name here means something else."""
    if arg.startswith('"'):
        return arg.strip('"'), None
    defs = consts.get(arg)
    if not defs:
        return None, None
    if path in defs:
        return defs[path], None
    if not re.fullmatch(r"[A-Z][A-Z0-9_]*", arg):
        return None, None
    values = set(defs.values())
    if len(values) == 1:
        return values.pop(), None
    return None, "%s: %s means %s in different files" % (path, arg, " or ".join(sorted(values)))


def balanced(text, start):
    """The text between the brace at `start` and its partner."""
    depth = 0
    for i in range(start, len(text)):
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
            if depth == 0:
                return text[start + 1:i]
    return ""


def top_level(text):
    """Comma-separated parts of a brace list at its own depth."""
    parts, depth, cur = [], 0, ""
    for tok in re.findall(r'"(?:[^"\\]|\\.)*"|[{}]|,|[^{}",]+', text):
        if tok == "," and depth == 0:
            parts.append(cur.strip())
            cur = ""
            continue
        depth += {"{": 1, "}": -1}.get(tok, 0)
        cur += tok
    if cur.strip():
        parts.append(cur.strip())
    return parts


def struct_fields(name, sources):
    """The members of `struct name { ... };` in declaration order, or None."""
    for text in sources.values():
        clean = COMMENT.sub("", text)
        m = re.search(r'\bstruct\s+%s\s*\{' % re.escape(name), clean)
        if m:
            body = balanced(clean, m.end() - 1)
            return [re.findall(r"\w+", d)[-1] for d in body.split(";") if re.findall(r"\w+", d)]
    return None


def find_table(table, text, sources):
    """(struct name, initializer text) of `TABLE[...] = {`, in the site's own
    file first, then anywhere in src/ (a table of keys another file owns)."""
    pattern = re.compile(r'\b(\w+)\s*(?:const\s+)?(?:\*\s*const\s+)?%s\s*\[[^\]]*\]\s*=\s*\{'
                         % re.escape(table))
    for candidate in [text] + [sources[p] for p in sorted(sources)]:
        clean = COMMENT.sub("", candidate)
        m = pattern.search(clean)
        if m:
            return m.group(1), balanced(clean, m.end() - 1)
    return None, None


def table_values(spec, text, sources):
    """The strings a table holds: TABLE (every element) or TABLE.field (its column)."""
    table, _, field = spec.partition(".")
    struct, body = find_table(table, text, sources)
    if body is None:
        return None
    elements = top_level(body)
    if not field:
        return [e.strip('"') for e in elements if e.startswith('"')]
    fields = struct_fields(struct, sources)
    if not fields or field not in fields:
        return None
    at = fields.index(field)
    out = []
    for e in elements:
        cells = top_level(e.strip()[1:-1])
        if at < len(cells) and cells[at].startswith('"'):
            out.append(cells[at].strip('"'))
    return out


# --------------------------------------------------------------------------
# Keys in use
# --------------------------------------------------------------------------

def prefs_calls(sources, consts):
    """(keys found, unread expressions per file, problems)."""
    keys, unread, problems = {}, {}, []
    for path, text in sorted(sources.items()):
        for m in PREFS_CALL.finditer(COMMENT.sub("", text)):
            arg = m.group(1).strip()
            if DECLARATION.match(arg):
                continue
            key, problem = resolve(arg, path, consts)
            if problem:
                problems.append(problem)
            if key and KEY_SHAPE.fullmatch(key):
                keys.setdefault(key, path)
            elif not problem:
                unread.setdefault(path, set()).add(norm(arg))
    return keys, unread, problems


def wrapper_keys(rows, sources, consts, keys, unread):
    """Keys passed to a wrapper an @wrapper row names, as its first argument.
    One the script cannot read joins the file's unread calls, so an @site row
    has to say what it reaches. Calls are looked for in the wrapper's file
    only."""
    problems = []
    for path, w in sorted(rows["@wrapper"].items()):
        text = sources.get(path)
        if text is None:
            problems.append("@wrapper %s: no such file" % path)
            continue
        for fn in sorted(w["what"]):
            calls = re.findall(r'\b%s\(\s*([^,)]+)' % re.escape(fn), COMMENT.sub("", text))
            calls = [a for a in calls if not DECLARATION.match(a.strip())]
            if not calls:
                problems.append("@wrapper %s: %s is never called there" % (path, fn))
            for arg in calls:
                key, _ = resolve(arg.strip(), path, consts)
                if key and KEY_SHAPE.fullmatch(key):
                    keys.setdefault(key, path)
                else:
                    unread.setdefault(path, set()).add(norm(arg))
    return problems


def site_keys(path, site, text, sources, keys):
    """The keys or patterns an @site row says its calls reach; problems."""
    problems = []
    for item in site["produces"]:
        if item.endswith("*"):
            keys.setdefault(item, path)
        elif re.fullmatch(r"[A-Za-z_]\w*(\.\w+)?", item) and not KEY_SHAPE.fullmatch(item):
            values = table_values(item, text, sources)
            if values is None:
                problems.append("@site %s: table %s not found there" % (path, item))
                continue
            for v in values:
                if v and KEY_SHAPE.fullmatch(v):
                    keys.setdefault(v, path)
        else:
            keys.setdefault(item, path)
    for prefix in KEY_FORMAT.findall(COMMENT.sub("", text)):
        if prefix + "*" not in site["produces"]:
            problems.append("@site %s: builds keys \"%s...\", which its row does not name as %s*"
                            % (path, prefix, prefix))
    return problems


def check_sites(rows, unread, sources, keys):
    """Every unread call is listed, every listed expression still passed."""
    problems = []
    for path, exprs in sorted(unread.items()):
        listed = rows["@site"].get(path, {}).get("what", set())
        for e in sorted(exprs - listed):
            problems.append("%s: prefs call with key %s, which no @site row lists" % (path, e))
    for path, site in sorted(rows["@site"].items()):
        if path not in sources:
            problems.append("@site %s: no such file" % path)
            continue
        for e in sorted(site["what"] - unread.get(path, set())):
            problems.append("@site %s: lists %s, which no prefs call there passes" % (path, e))
        problems += site_keys(path, site, sources[path], sources, keys)
    return problems


# --------------------------------------------------------------------------
# The rows against src/
# --------------------------------------------------------------------------

def registry_rows(sources):
    """id -> (kind, row text without comments) for every row of the registry table."""
    text = COMMENT.sub("", sources.get(REGISTRY, ""))
    found = list(REGISTRY_ROW.finditer(text))
    out = {}
    for i, m in enumerate(found):
        end = found[i + 1].start() if i + 1 < len(found) else len(text)
        out[m.group(1)] = (m.group(2), text[m.start():end])
    return out


def check_registry_place(key, which, side, reg):
    """None when a "registry" place fits the registry row's sides."""
    if key not in reg:
        return "%s: %s says registry, but %s has no row '%s'" % (key, which, REGISTRY, key)
    kind, row = reg[key]
    device_only = "SIDES_DEVICE" in row
    if which == "web" and device_only:
        return "%s: web says registry, but the registry row is SIDES_DEVICE" % key
    # What the browser gives a control: every switch, and a choice of the
    # backend options (settingsJson(), page_backend.cpp); a choice of Spools
    # & scale shows there without one.
    shown = kind == "SET_BOOL" or (kind == "SET_ENUM" and "SEC_SCALE" not in row)
    if side == "device" and shown and not device_only:
        return "%s: scale only, but the registry shows it in the browser too" % key
    return None


def check_place(key, which, r, sources, reg):
    """None when the place named for one side exists, otherwise what is wrong."""
    ref = r[which]
    if ref == "registry":
        return check_registry_place(key, which, r["side"], reg)
    path, _, needle = ref.partition(":")
    if path not in sources:
        return "%s: %s names src/%s, which does not exist" % (key, which, path)
    if needle and needle not in sources[path]:
        return "%s: %s names '%s' in src/%s, which it does not hold" % (key, which, needle, path)
    if not needle and '"%s' % key.rstrip("*") not in sources[path]:
        return "%s: %s names src/%s without :text, and the file does not name the key" % (key, which, path)
    return None


def in_use(key, sources):
    """Whether src/ still names the key, or a pattern's prefix."""
    needle = '"%s' % key[:-1] if key.endswith("*") else '"%s"' % key
    return any(needle in t for t in sources.values())


def check_rows(rows, sources):
    """The rows against src/: still in use, and every place they name real."""
    problems, reg = [], registry_rows(sources)
    for key, r in sorted(rows.items()):
        if not in_use(key, sources):
            problems.append("%s: listed, but src/ no longer names it" % key)
        for which in ("device", "web"):
            if r["side"] not in ("both", which):
                continue
            if not r[which] or r[which] == "-":
                problems.append("%s: %s, but no %s place named" % (key, r["side"], which))
                continue
            p = check_place(key, which, r, sources, reg)
            if p:
                problems.append(p)
    return problems


def run(manifest_text, sources):
    rows, problems = parse_manifest(manifest_text)
    consts = constants(sources)
    keys, unread, p = prefs_calls(sources, consts)
    problems += p
    for key in registry_rows(sources):
        keys.setdefault(key, REGISTRY)
    problems += wrapper_keys(rows, sources, consts, keys, unread)
    problems += check_sites(rows, unread, sources, keys)
    for key, path in sorted(keys.items()):
        if not covered(key, rows["keys"]):
            problems.append("%s: used in src/%s, but not in tools/settings_sides.tsv" % (key, path))
    problems += check_rows(rows["keys"], sources)
    return rows["keys"], problems


# --------------------------------------------------------------------------
# Selftest: one passing tree, then one change per check that must fail it
# --------------------------------------------------------------------------

SELF_SRC = {
    "ui/a.cpp": 'prefsPutBool("both_k", v); prefsPutBool(K_DEV, v);\n#define K_DEV "dev_k"\n'
                'static void saveB(const char *key, bool v) { prefsPutBool(key, v); }\n'
                'saveB("wrap_k", 1); saveB(r.k, 0);\n'
                'struct Wr { const char* k; };\nstatic const Wr WR[] = { {"wt_k"} };\n',
    "web/b.cpp": 'srv.on("/api/x"); prefsGetBool("both_k", 0); prefsGetBool("new_k", 0);',
    "s/t.h": "struct Fam { const char* name; // log\n const char* mode_key; bool on; };",
    "s/t.cpp": 'static const Fam FAMS[] = { {"Cr", "cr_m", true}, {"Sn", "sn_m", false} };\n'
               'static const char* const RK[2] = { "rk0", "rk1" };\n'
               'prefsGetUChar(f.mode_key, 0); prefsGetString(RK[i]);\n'
               'snprintf(key, sizeof(key), "dyn_%s", n); prefsPutInt(key, 1);\n',
    REGISTRY: '{ "reg_k", SET_BOOL, x }, // not SIDES_DEVICE\n{ "regd_k", SET_BOOL, x, SIDES_DEVICE },\n'
              '{ "rege_k", SET_ENUM, x },\n',
}

SELF_GOOD = (
    "both_k\tboth\tui/a.cpp\tweb/b.cpp:/api/x\n"
    "dev_k\tdevice\tui/a.cpp:K_DEV\t-\twhy\n"
    "reg_k\tboth\tregistry\tregistry\n"
    "regd_k\tdevice\tregistry\t-\tdrying\n"
    "rege_k\tboth\tregistry\tregistry\n"
    "new_k\tinternal\t-\t-\tstate\n"
    "wrap_k\tdevice\tui/a.cpp\t-\twhy\n"
    "wt_k\tinternal\t-\t-\tx\n"
    "cr_m\tinternal\t-\t-\tx\n"
    "sn_m\tinternal\t-\t-\tx\n"
    "rk*\tinternal\t-\t-\tx\n"
    "dyn_*\tinternal\t-\t-\tx\n"
    "@site\tui/a.cpp\tkey,r.k\tWR.k\tthe wrapper below\n"
    "@wrapper\tui/a.cpp\tsaveB\tsound switches\n"
    "@site\ts/t.cpp\tf.mode_key,RK[i],key\tFAMS.mode_key,RK,dyn_*\ttables\n"
)


def expect_fail(manifest, src, words):
    _, p = run(manifest, src)
    assert any(words in x for x in p), (words, p)


def selftest_new_checks(g, src):
    """The checks added with the @ rows, each made to fail once."""
    # An unread call nobody listed, and a listed one that is gone.
    expect_fail(g.replace("f.mode_key,RK[i],key", "RK[i],key"), src, "no @site row lists")
    expect_fail(g.replace("f.mode_key,RK[i],key", "f.mode_key,RK[i],key,gone"), src, "no prefs call there passes")
    expect_fail(g.replace("\tWR.k\tthe wrapper below", "\tWR.k\t"), src, "says not why")
    # A table's keys need rows: by field, and every element of a plain array.
    expect_fail(g.replace("sn_m\tinternal\t-\t-\tx\n", ""), src, "sn_m: used")
    expect_fail(g.replace("rk*\tinternal\t-\t-\tx\n", ""), src, "rk0: used")
    expect_fail(g.replace("FAMS.mode_key", "FAMS.nope"), src, "table FAMS.nope not found")
    # A built key needs its pattern named, and a row for it.
    expect_fail(g.replace("RK,dyn_*", "RK"), src, 'builds keys "dyn_..."')
    expect_fail(g.replace("dyn_*\tinternal\t-\t-\tx\n", ""), src, "dyn_*: used")
    # A wrapper's keys count; one never called is reported.
    expect_fail(g.replace("wrap_k\tdevice\tui/a.cpp\t-\twhy\n", ""), src, "wrap_k: used")
    expect_fail(g.replace("\tsaveB\t", "\tsaveC\t"), src, "saveC is never called")
    expect_fail(g.replace("\tkey,r.k\t", "\tkey\t"), src, "key r.k, which no @site")
    # Another file's lower-case variable is no constant here.
    loc = dict(src, **{"ui/c.cpp": 'const char* lk = "loc_k";', "ui/d.cpp": "prefsGetBool(lk, 0);"})
    expect_fail(g, loc, "key lk, which no @site")
    # A constant that means two keys in two files, read in a third.
    two = dict(src, **{"ui/c.cpp": '#define K_DEV "other_k"\n', "ui/d.cpp": "prefsGetBool(K_DEV, 0);"})
    expect_fail(g, two, "K_DEV means")
    # Registry sides: the browser cannot have a SIDES_DEVICE row, and a scale
    # only row cannot be a switch the browser shows.
    expect_fail(g.replace("regd_k\tdevice\tregistry\t-", "regd_k\tboth\tregistry\tregistry"), src, "SIDES_DEVICE")
    expect_fail(g.replace("reg_k\tboth\tregistry\tregistry", "reg_k\tdevice\tregistry\t-\tx"), src, "browser too")
    expect_fail(g.replace("rege_k\tboth\tregistry\tregistry", "rege_k\tdevice\tregistry\t-\tx"), src, "browser too")
    # A place without :text has to name the key.
    expect_fail(g.replace("dev_k\tdevice\tui/a.cpp:K_DEV", "dev_k\tdevice\tweb/b.cpp"), src, "without :text")


def selftest():
    src, g = SELF_SRC, SELF_GOOD
    _, p = run(g, src)
    assert p == [], p
    expect_fail(g.replace("new_k\tinternal\t-\t-\tstate\n", ""), src, "new_k: used")
    expect_fail(g.replace("dev_k\tdevice\tui/a.cpp:K_DEV\t-\twhy", "dev_k\tdevice\tui/a.cpp:K_DEV\t-\t"), src, "says not why")
    expect_fail(g.replace("/api/x", "/api/y"), src, "does not hold")
    expect_fail(g + "gone_k\tinternal\t-\t-\tx\n", src, "gone_k: listed")
    expect_fail(g.replace("reg_k\tboth", "reg_k\tbouth"), src, "not one of")
    expect_fail(g.replace("registry\tregistry", "ui/zz.cpp\tregistry"), src, "does not exist")
    selftest_new_checks(g, src)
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
