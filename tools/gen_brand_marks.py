#!/usr/bin/env python3
# ============================================================
#  SpoolmanScale - gen_brand_marks.py
#  The backends' marks, for the web page and for the panel
# ============================================================
#
# Each backend's mark is drawn here once and written twice:
#   src/web/pages/page_backend_mark_svgs.cpp  inline SVG, 16 x 18 px in front
#       of the backend's name on the backend page. Below about 600 bytes each,
#       so every point sits on a coarse grid: rounded in absolute coordinates
#       first and only then written relative, so the errors cannot add up.
#   src/ui/backend_mark_images.cpp  the same marks rendered by Chrome to
#       32 x 32 px images (RGB565 and alpha, LVGL's TRUE_COLOR_ALPHA at 16 bit
#       colour without swap) for the backend choice on the panel.
# Both tables follow the order of BackendMark in services/backend_marks.h.
#
#   Spoolman  client/icons/spoolman.svg of Donkie/Spoolman (MIT, (c) 2023
#             Daniel Hultgren): its paths, transformed and rounded.
#   FilaMan   frontend/public/logo.png of Fire-Devils/filaman-system (MIT,
#             (c) 2026 Manuel Weiser): the logo is a picture with the name
#             across the spool, so the spool is redrawn from ellipses measured
#             on that picture (567 px square), without the name.
#   BamBuddy  frontend/public/img/favicon.png of maziggy/bambuddy (AGPL-3.0;
#             use being cleared by Nikolai with its author): traced by hand on
#             a grid laid over the 512 px favicon.
#   Spooly    the partner's own reduced mark, taken as it is.
#
#   python3 tools/gen_brand_marks.py [SRC_DIR]
#
# SRC_DIR (default images/images_not_for_github/backend-zeichen) holds the
# originals under the names in ORIGINALS; the previews go there too:
# <name>.svg, compare.png (original, the mark at its page size beside its
# name, the mark large, light and dark ground) and panel.png (the panel
# images as stored, light and dark ground, four times enlarged). Needs Google
# Chrome (SIM_CHROME, as for the simulator's webshot) and ImageMagick.

import os
import re
import subprocess
import sys
import tempfile

SPOOLMAN_BOX = 220.0          # the Spoolman icon's own viewBox, square
SPOOLMAN_GRID = 22            # target viewBox edge
FILAMAN_PX = 567.0            # edge of the FilaMan picture the ellipses were measured on
FILAMAN_LEFT, FILAMAN_TOP = 75.0, 70.0   # where the spool starts on that picture
FILAMAN_EDGE_PX = 420.0       # spool size on the picture, maps to the grid
FILAMAN_GRID = 21             # target viewBox width; the height leaves room for the outline
FILAMAN_HEIGHT = 22
PANEL_PX = 32                 # edge of the panel images
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_SRC = os.path.join(ROOT, "images", "images_not_for_github", "backend-zeichen")
WEB_OUT = os.path.join(ROOT, "src", "web", "pages", "page_backend_mark_svgs.cpp")
PANEL_OUT = os.path.join(ROOT, "src", "ui", "backend_mark_images.cpp")
# In BackendMark order (services/backend_marks.h), BACKEND_MARK_NONE left out.
ORIGINALS = (("spoolman", "spoolman-original.svg"), ("filaman", "filaman-original.png"),
             ("bambuddy", "bambuddy-favicon-original.png"), ("spooly", "spooly-original.svg"))


def fmt(units, decimals):
    """A grid value as the shortest SVG number: '.5', '-1.2', '3'."""
    if decimals == 0:
        return str(units)
    text = f"{abs(units) / 10 ** decimals:.{decimals}f}".rstrip("0").rstrip(".")
    if text.startswith("0."):
        text = text[1:]
    if text == "":
        text = "0"
    return ("-" if units < 0 and text != "0" else "") + text


def join(numbers):
    """Numbers without the separators SVG lets you drop."""
    out = ""
    for n in numbers:
        needs_space = out and not n.startswith("-") and not (
            n.startswith(".") and "." in re.split(r"[ -]", out)[-1])
        out += (" " if needs_space else "") + n
    return out


def tokens(d):
    return re.findall(r"[MCLZmclz]|-?\d*\.?\d+(?:e-?\d+)?", d)


def parse(d):
    """Absolute M/C/L/Z path data into (command, [(x, y), ...]) segments."""
    out, toks, i = [], tokens(d), 0
    arity = {"M": 1, "L": 1, "C": 3, "Z": 0}
    while i < len(toks):
        cmd = toks[i].upper()
        assert cmd in arity and (toks[i].isupper() or cmd == "Z"), f"unsupported command {toks[i]}"
        i += 1
        pts = []
        for _ in range(arity[cmd]):
            pts.append((float(toks[i]), float(toks[i + 1])))
            i += 2
        out.append((cmd, pts))
    return out


def transform(segments, m):
    a, b, c, d, e, f = m
    return [(cmd, [(a * x + c * y + e, b * x + d * y + f) for x, y in pts])
            for cmd, pts in segments]


def relative(segments, scale, decimals):
    """Rounds every point absolutely, then writes it relative to the last."""
    unit = 10 ** decimals
    snap = lambda v: round(v * scale * unit)
    out, cur, start, last_cmd = "", (0, 0), (0, 0), ""
    for cmd, pts in segments:
        if cmd == "Z":
            out += "z"
            cur, last_cmd = start, "z"
            continue
        grid = [(snap(x), snap(y)) for x, y in pts]
        if cmd == "L" and grid[0] == cur:
            continue                      # a line of length 0 after rounding
        nums = [fmt(v, decimals) for gx, gy in grid
                for v in (gx - cur[0], gy - cur[1])]
        letter = cmd.lower()
        if cmd == "M":
            start = grid[0]
            letter = "M" if not out else "m"
        sep = "" if letter == last_cmd and letter != "M" else letter
        body = join(nums)
        if sep == "" and not body.startswith("-"):
            body = " " + body
        out += sep + body
        cur, last_cmd = grid[-1], letter
    return out


def svg_attr(style, key):
    m = re.search(key + r":([^;\"]+)", style)
    return m.group(1) if m else None


def spoolman_paths(path):
    """(fill, absolute segments) for every path of the Spoolman icon."""
    src = open(path, encoding="utf-8").read()
    found = []
    for el in re.findall(r"<path [^>]*>", src):
        fill = svg_attr(re.search(r'style="([^"]*)"', el).group(1), "fill")
        d = re.search(r' d="([^"]*)"', el).group(1)
        m = [float(v) for v in re.search(r"matrix\(([^)]*)\)", el).group(1).split(",")]
        found.append((fill, transform(parse(d), m)))
    return found


def spoolman_mark(path):
    """Orange tile, dark spool, three grey holes; the black rims of the holes
    are left out: at 16 px they are under half a pixel wide."""
    scale = SPOOLMAN_GRID / SPOOLMAN_BOX
    paths = spoolman_paths(path)
    holes = "".join(relative(seg, scale, 1) for fill, seg in paths if fill == "#bebebe")
    return (f"0 0 {SPOOLMAN_GRID} {SPOOLMAN_GRID}",
            f"<rect width='{SPOOLMAN_GRID}' height='{SPOOLMAN_GRID}' rx='4.7' fill='#DC7734'/>"
            "<circle cx='11' cy='11' r='9' fill='#343434'/>"
            f"<path fill='#BEBEBE' d='{holes}'/>")


def fm(v, axis):
    """A length or position measured on the FilaMan picture, in grid units."""
    origin = {"x": FILAMAN_LEFT, "y": FILAMAN_TOP, "": 0.0}[axis]
    return fmt(round((v - origin) * FILAMAN_GRID / FILAMAN_EDGE_PX * 10), 1)


def ellipse(cx, cy, rx, ry, attrs):
    return (f"<ellipse cx='{fm(cx, 'x')}' cy='{fm(cy, 'y')}' rx='{fm(rx, '')}' "
            f"ry='{fm(ry, '')}' {attrs}/>")


def filaman_mark():
    """(viewBox, inside) of the FilaMan mark. Back of the spool (blue, its upper half cyan), the yellow front flange
    with its spokes as one dashed ring, the black hub with the pink ring the
    picture writes its text on."""
    back = (336, 282, 150, 199)
    upper = (f"<path fill='#0FBED3' d='M{fm(back[0] - back[2], 'x')} {fm(back[1], 'y')}"
             f"a{fm(back[2], '')} {fm(back[3], '')} 0 0 1 {fm(2 * back[2], '')} 0z'/>")
    return (f"0 0 {FILAMAN_GRID} {FILAMAN_HEIGHT}",
            ellipse(*back, "fill='#375F94' stroke='#000' stroke-width='.6'")
            + upper
            + ellipse(231, 292, 150, 201, "fill='#B4A62D' stroke='#000' stroke-width='.6'")
            + ellipse(231, 291, 124, 162,
                      "fill='none' stroke='#000' stroke-width='2.6' stroke-dasharray='.4 .9'")
            + ellipse(231, 290, 98, 122, "fill='#000'")
            + ellipse(231, 290, 76, 96, "fill='none' stroke='#FB1F89' stroke-width='.9'"))


def bambuddy_mark():
    """Traced on a 44 grid (the favicon in 22 cells, halved) so that every
    point is a whole number. The white B with its thick black outline (stroke
    under the fill, so no silhouette of its own); the black counters with the
    nozzle punched out (evenodd) and the bamboo joint; leaf and spool share one
    outline, and the spool is one path: its fill hides the open ring lines,
    the outline draws them."""
    b_outer = "M3 5C3 3 4 2 6 2h22c7 0 10 4 10 9s-2 6-4 8c3 1 5 4 5 8v14H3z"
    counters = ("M9 7h6V2h2v10h7V2h1v5h5c3 0 3 3 3 6s-1 5-4 5H11v5h22v11H9z"
                "M3 20h6v1H3zM18 14h5l-2.5 4z")
    leaf = "M4 41C6 30 16 23 28 22 25 32 16 40 4 41z"
    spool = ("M23 33v7c0 4 18 4 18 0v-7a9 4 0 1 0-18 0 9 4 0 1 0 18 0"
             "M23 36c0 3 18 3 18 0M29 32a3 1 0 1 0 6 0 3 1 0 1 0-6 0")
    return ("0 0 44 44",
            f"<path fill='#fff' stroke='#000' stroke-width='5' stroke-linejoin='round' paint-order='stroke' d='{b_outer}'/>"
            f"<path fill-rule='evenodd' d='{counters}'/>"
            f"<g stroke='#000'><path fill='#284' d='{leaf}'/>"
            f"<path fill='#395' d='{spool}'/></g>")


def spooly_mark(path):
    """The partner's mark as it comes: its viewBox and what is inside."""
    src = open(path, encoding="utf-8").read().replace('"', "'")
    view_box = re.search(r"viewBox='([^']*)'", src).group(1)
    body = re.search(r"<svg[^>]*>(.*)</svg>", src, re.S).group(1).strip()
    return view_box, body


def svg(view_box, body, attrs="class='pmark'"):
    """The whole element, the way the page writes it around a mark."""
    return f"<svg {attrs} viewBox='{view_box}'>{body}</svg>"


CHROME = os.environ.get(
    "SIM_CHROME", "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome")
GROUNDS = (("#FFFFFF", "#1C1E21"), ("#15171A", "#E6E8EB"))   # (page, text)
XMLNS = "xmlns='http://www.w3.org/2000/svg'"


def chrome_shot(html_file, shot, width, height, scale, transparent=False):
    args = [CHROME, "--headless=new", "--disable-gpu", "--hide-scrollbars",
            f"--force-device-scale-factor={scale}", f"--window-size={width},{height}",
            f"--screenshot={shot}", "file://" + os.path.abspath(html_file)]
    if transparent:
        args.insert(1, "--default-background-color=00000000")
    subprocess.run(args, check=True, capture_output=True)


def compare_cell(name, mark, original):
    """Original, the mark beside its name the size the page draws it, and the
    mark large; the page's CSS for .pmark is copied here."""
    big = svg(*mark, "width='96' height='96'")
    return (f"<td><img src='{original}' height='64'></td>"
            f"<td><span class='tab'>{svg(*mark)}{name}</span></td><td>{big}</td>")


def compare(src_dir, marks):
    """compare.png: every mark on a light and a dark ground, drawn by Chrome
    (ImageMagick's own SVG renderer gets the Spoolman transforms wrong)."""
    rows = ""
    for page, text in GROUNDS:
        cells = "".join(compare_cell(name, mark, os.path.join(src_dir, file))
                        for (name, mark), (_, file) in zip(marks, ORIGINALS))
        rows += f"<tr style='background:{page};color:{text}'>{cells}</tr>"
    html = ("<html><body style='margin:0;font:550 13.5px system-ui'><style>"
            "td{padding:10px 14px}.pmark{width:16px;height:18px;vertical-align:middle;"
            "margin:-3px 7px 0 0}.tab{display:inline-block;padding:9px 16px;"
            "border:1px solid #8884;border-radius:9px}</style>"
            f"<table cellspacing='0'>{rows}</table></body></html>")
    page_file = os.path.join(src_dir, "compare.html")
    with open(page_file, "w", encoding="utf-8") as f:
        f.write(html)
    chrome_shot(page_file, os.path.join(src_dir, "compare.png"), 1600, 260, 2)


def c_string(text, indent="    "):
    """A C string literal, split into lines of about 96 characters."""
    parts = [text[i:i + 96] for i in range(0, len(text), 96)]
    return "\n".join(f'{indent}"{p}"' for p in parts)


def write_web(marks):
    out = ["// Generated by tools/gen_brand_marks.py - do not edit, run the script.",
           "// Each backend's mark for the backend page; the page writes the <svg>",
           "// element around it (page_backend_marks.cpp). Sources and licences: the",
           "// script's header.",
           '#include "web/pages/page_backend_mark_svgs.h"', "",
           "const BackendMarkSvg BACKEND_MARK_SVG[BACKEND_MARK_COUNT] = {",
           "  { nullptr, nullptr },  // BACKEND_MARK_NONE"]
    for name, (view_box, body) in marks:
        out.append(f'  {{ "{view_box}",  // {name}, {len(body.encode())} bytes')
        out.append(c_string(body) + " },")
    out.append("};")
    with open(WEB_OUT, "w", encoding="utf-8") as f:
        f.write("\n".join(out) + "\n")


def render_panel(marks, work):
    """Every mark at PANEL_PX on a transparent ground, as RGBA bytes."""
    cells = "".join(f"<img src='{name}.svg' style='position:absolute;left:{i * 40}px;top:0;"
                    f"width:{PANEL_PX}px;height:{PANEL_PX}px'>"
                    for i, (name, _) in enumerate(marks))
    for name, mark in marks:
        with open(os.path.join(work, name + ".svg"), "w", encoding="utf-8") as f:
            f.write(svg(*mark, XMLNS))
    page = os.path.join(work, "panel.html")
    with open(page, "w", encoding="utf-8") as f:
        f.write(f"<html><body style='margin:0;background:transparent'>{cells}</body></html>")
    shot = os.path.join(work, "panel.png")
    chrome_shot(page, shot, 40 * len(marks), 40, 1, transparent=True)
    pixels = []
    for i in range(len(marks)):
        raw = subprocess.run(["magick", shot, "-crop", f"{PANEL_PX}x{PANEL_PX}+{i * 40}+0",
                              "+repage", "-depth", "8", "RGBA:-"],
                             check=True, capture_output=True).stdout
        assert len(raw) == PANEL_PX * PANEL_PX * 4, "Chrome drew less than the image"
        pixels.append(raw)
    return pixels


def rgb565_alpha(raw):
    """RGBA bytes to LVGL's TRUE_COLOR_ALPHA at 16 bit without swap: the colour
    as a little-endian RGB565 word, then the alpha byte."""
    out = bytearray()
    for i in range(0, len(raw), 4):
        r, g, b, a = raw[i:i + 4]
        c = 0 if a == 0 else ((r * 31 + 127) // 255) << 11 | ((g * 63 + 127) // 255) << 5 \
            | ((b * 31 + 127) // 255)
        out += bytes((c & 0xFF, c >> 8, a))
    return out


def write_panel(marks, images):
    out = ["// Generated by tools/gen_brand_marks.py - do not edit, run the script.",
           f"// The backends' marks for the panel, {PANEL_PX} x {PANEL_PX} px, RGB565 and",
           "// alpha. Sources and licences: the script's header.",
           '#include "ui/backend_mark_images.h"', ""]
    names = []
    for (name, _), data in zip(marks, images):
        array = f"MARK_{name.upper()}_MAP"
        out.append(f"static const uint8_t {array}[] = {{")
        for i in range(0, len(data), 16):
            out.append("  " + " ".join(f"0x{v:02x}," for v in data[i:i + 16]))
        out += ["};", f"static const lv_img_dsc_t MARK_{name.upper()} = {{",
                f"  {{LV_IMG_CF_TRUE_COLOR_ALPHA, 0, 0, {PANEL_PX}, {PANEL_PX}}},"
                f" sizeof({array}), {array}}};", ""]
        names.append(f"&MARK_{name.upper()}")
    out += ["static const lv_img_dsc_t *const MARKS[BACKEND_MARK_COUNT] = {",
            "  nullptr, " + ", ".join(names) + "};", "",
            "const lv_img_dsc_t *backendMarkImage(BackendMark mark) {",
            "  return mark < BACKEND_MARK_COUNT ? MARKS[mark] : nullptr;", "}"]
    with open(PANEL_OUT, "w", encoding="utf-8") as f:
        f.write("\n".join(out) + "\n")


def decode(data, i):
    """One stored pixel back to (r, g, b, alpha), 0-255."""
    c = data[i] | data[i + 1] << 8
    return ((c >> 11) * 255 // 31, (c >> 5 & 63) * 255 // 63, (c & 31) * 255 // 31, data[i + 2])


def preview_panel(src_dir, images, work):
    """panel.png: the stored images decoded again over a light and a dark
    ground, one 40 px cell each, enlarged four times."""
    cell = 40
    pad = (cell - PANEL_PX) // 2
    grounds = ((255, 255, 255), (21, 23, 26))
    out = bytearray()
    for ground in grounds:
        for y in range(cell):
            for data in images:
                for x in range(cell):
                    px, py = x - pad, y - pad
                    if not (0 <= px < PANEL_PX and 0 <= py < PANEL_PX):
                        out += bytes(ground)
                        continue
                    *rgb, a = decode(data, (py * PANEL_PX + px) * 3)
                    out += bytes((c * a + g * (255 - a)) // 255 for c, g in zip(rgb, ground))
    raw = os.path.join(work, "preview.rgb")
    with open(raw, "wb") as f:
        f.write(out)
    subprocess.run(["magick", "-size", f"{cell * len(images)}x{cell * len(grounds)}",
                    "-depth", "8", "RGB:" + raw, "-filter", "point", "-resize", "400%",
                    os.path.join(src_dir, "panel.png")], check=True)


def main():
    src_dir = sys.argv[1] if len(sys.argv) > 1 else DEFAULT_SRC
    files = {name: os.path.join(src_dir, file) for name, file in ORIGINALS}
    marks = [("spoolman", spoolman_mark(files["spoolman"])), ("filaman", filaman_mark()),
             ("bambuddy", bambuddy_mark()), ("spooly", spooly_mark(files["spooly"]))]
    for name, mark in marks:
        print(f"{name}: {len(mark[1].encode())} bytes inside, viewBox {mark[0]}")
        with open(os.path.join(src_dir, name + ".svg"), "w", encoding="utf-8") as f:
            f.write(svg(*mark, XMLNS))
    write_web(marks)
    compare(src_dir, marks)
    with tempfile.TemporaryDirectory() as work:
        images = [rgb565_alpha(raw) for raw in render_panel(marks, work)]
        write_panel(marks, images)
        preview_panel(src_dir, images, work)
    print(f"wrote {os.path.relpath(WEB_OUT, ROOT)} and {os.path.relpath(PANEL_OUT, ROOT)}")


if __name__ == "__main__":
    main()
