"""Compile the time zone table (services/time_zones.cpp) and hold it against
tzdata (test/fixtures/tz/tz_reference.tsv, tools/gen_tz_reference.py):

- newlib reads every string as meant (no negative rule time, names of 3 to
  10 characters),
- every row runs like the zone it names, from 2027 to 2036,
- every inhabited zone of tzdata has a row that runs like it,
- every string that shipped before is still a row, so a stored zone keeps its
  name, and every id and string names one row only,
- the regions: each row but UTC sits in one, none lists more than a screen
  holds without the PSRAM stutter.
"""
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import posix_tz

root = Path(__file__).parents[1]
FIRST_YEAR, LAST_YEAR = 2027, 2036
# Rows per region the picker builds at most (ui/timezone_screen.cpp).
REGION_ROWS_MAX = 20

# The rows whose string is not tzdata's, and how far they may be off: seconds
# per year, counted as the time the two disagree.
APPROXIMATE = {
    # newlib reads "/-1" as 65535 hours, so the spring change waits for 0:00.
    "America/Nuuk": 3600,
}
# Zones tzdata itself cannot put in a rule (lunar calendar, a one-off year):
# the row has tzdata's footer, and the zone is only held to that.
FOOTER_ONLY = {"America/Havana", "Asia/Gaza", "Asia/Hebron"}
# Zones without a row, and why.
NO_ROW = {
    "Antarctica/Troll": "a research station that follows Norway's summer from UTC+0",
}
# Every string the table had before 0.9.4. A device stores it, so it must keep
# finding its row.
SHIPPED = [
    "UTC0", "CET-1CEST,M3.5.0,M10.5.0/3", "GMT0BST,M3.5.0/1,M10.5.0",
    "EET-2EEST,M3.5.0/3,M10.5.0/4", "<+03>-3", "SAST-2", "WAT-1",
    "AST4ADT,M3.2.0,M11.1.0", "EST5EDT,M3.2.0,M11.1.0", "CST6CDT,M3.2.0,M11.1.0",
    "CST6", "MST7MDT,M3.2.0,M11.1.0", "MST7", "PST8PDT,M3.2.0,M11.1.0",
    "AKST9AKDT,M3.2.0,M11.1.0", "HST10", "NZST-12NZDT,M9.5.0,M4.1.0/3",
    "AEST-10AEDT,M10.1.0,M4.1.0/3", "AEST-10", "ACST-9:30ACDT,M10.1.0,M4.1.0/3",
    "JST-9", "<+08>-8", "<+07>-7", "IST-5:30", "<+04>-4", "<-03>3",
]

DUMP = r"""
#include "services/time_zones.h"
#include <cstdio>
int main() {
  for (size_t i = 0; i < TZ_COUNT; i++) {
    const TimeZoneEntry &z = TZ_LIST[i];
    std::printf("%s\t%s\t%s\t%s\t%s\t%u\n", z.id, z.name, z.tz, z.offset, z.cities, z.regions);
  }
  for (uint8_t r = 0; r <= TZ_REGION_COUNT; r++) std::printf("region\t%u\n", timeZoneRegionBit(r));
  std::printf("find\t%d\t%d\t%d\t%d\n", timeZoneFindId("Europe/Berlin"),
              timeZoneFindPosix("CET-1CEST,M3.5.0,M10.5.0/3"), timeZoneFindId("Nowhere/X"),
              timeZoneFindPosix(""));
  // id, string: the same row; a downgrade changed the string; the row's rule
  // changed (string unknown); string only; nothing stored; a hand-set string.
  std::printf("resolve\t%d\t%d\t%d\t%d\t%d\t%d\n",
              timeZoneResolve("Asia/Tokyo", "JST-9", 7),
              timeZoneResolve("Asia/Tokyo", "CET-1CEST,M3.5.0,M10.5.0/3", 7),
              timeZoneResolve("Asia/Tokyo", "JST-8", 7),
              timeZoneResolve("", "JST-9", 7),
              timeZoneResolve("", "", 7),
              timeZoneResolve("", "XYZ-3", 7));
}
"""


def dump_table():
    with tempfile.TemporaryDirectory() as tmp:
        src, exe = Path(tmp) / "dump.cpp", Path(tmp) / "dump"
        src.write_text(DUMP)
        subprocess.run(["c++", "-std=c++17", "-Wall", "-Werror", "-I", str(root / "src"),
                        str(src), str(root / "src/services/time_zones.cpp"), "-o", str(exe)],
                       check=True)
        out = subprocess.run([str(exe)], check=True, capture_output=True, text=True).stdout
    rows, regions, find, resolve = [], [], None, None
    for line in out.splitlines():
        f = line.split("\t")
        if f[0] == "region":
            regions.append(int(f[1]))
        elif f[0] == "find":
            find = [int(x) for x in f[1:]]
        elif f[0] == "resolve":
            resolve = [int(x) for x in f[1:]]
        else:
            rows.append(dict(id=f[0], name=f[1], tz=f[2], offset=f[3], cities=f[4], regions=int(f[5])))
    return rows, regions, find, resolve


def load_reference():
    ref = {}
    lines = (root / "test/fixtures/tz/tz_reference.tsv").read_text().splitlines()
    for line in lines[2:]:
        zone, country, footer, agrees = line.split("\t")
        ref[zone] = dict(country=country, footer=footer, agrees=agrees == "yes")
    return ref


def disagreement_s(a, b):
    """Seconds per year at most in which two strings give different offsets."""
    ta, tb = posix_tz.transitions(a, FIRST_YEAR, LAST_YEAR), posix_tz.transitions(b, FIRST_YEAR, LAST_YEAR)
    if len(ta) != len(tb) or any(x[1] != y[1] for x, y in zip(ta, tb)):
        return None
    worst = 0
    for year in range(FIRST_YEAR, LAST_YEAR + 1):
        pairs = [(x[0], y[0]) for x, y in zip(ta, tb) if time.gmtime(x[0]).tm_year == year]
        worst = max(worst, sum(abs(x - y) for x, y in pairs))
    return worst


def main():
    rows, regions, find, resolve = dump_table()
    ref = load_reference()
    errors = []
    by_tz = {}

    for i, r in enumerate(rows):
        try:
            posix_tz.parse(r["tz"], newlib=True)
        except posix_tz.TzError as e:
            errors.append(f"{r['id']}: {e}")
            continue
        by_tz.setdefault(r["tz"], []).append(i)
        if r["id"] == "Etc/UTC":
            continue
        z = ref.get(r["id"])
        if not z:
            errors.append(f"{r['id']}: not a zone of tzdata")
            continue
        if r["id"] in APPROXIMATE:
            off = disagreement_s(r["tz"], z["footer"])
            if off is None or off > APPROXIMATE[r["id"]]:
                errors.append(f"{r['id']}: {r['tz']} is off by {off} s a year, allowed {APPROXIMATE[r['id']]}")
        elif not posix_tz.same_behaviour(r["tz"], z["footer"], FIRST_YEAR, LAST_YEAR):
            errors.append(f"{r['id']}: {r['tz']} does not run like tzdata's {z['footer']}")

    for tz, idx in by_tz.items():
        if len(idx) > 1:
            errors.append(f"{tz} is the string of {len(idx)} rows: a stored zone would find the first only")
    ids = [r["id"] for r in rows]
    for i in set(ids):
        if ids.count(i) > 1:
            errors.append(f"id {i} twice")
    for tz in SHIPPED:
        if tz not in by_tz:
            errors.append(f"shipped string {tz} has no row: a device that stored it loses its name")

    covered = 0
    for zone, z in sorted(ref.items()):
        if zone in NO_ROW:
            continue
        if not z["agrees"] and zone not in FOOTER_ONLY:
            errors.append(f"{zone}: tzdata lists changes its rule does not hold, and the test does not say why")
        hit = [r for r in rows if r["id"] in APPROXIMATE and disagreement_s(r["tz"], z["footer"]) is not None
               and disagreement_s(r["tz"], z["footer"]) <= APPROXIMATE[r["id"]]]
        hit += [r for r in rows if posix_tz.same_behaviour(r["tz"], z["footer"], FIRST_YEAR, LAST_YEAR)]
        if not hit:
            errors.append(f"{zone} ({z['country']}, {z['footer']}) has no row")
        else:
            covered += 1

    utc = [r for r in rows if r["regions"] == 0]
    if [r["id"] for r in utc] != ["Etc/UTC"]:
        errors.append(f"only UTC may sit outside the regions: {[r['id'] for r in utc]}")
    if sorted(regions[:-1]) != sorted(1 << b for b in range(len(regions) - 1)) or regions[-1] != 0:
        errors.append(f"region order {regions} is not each bit once, then 0")
    for bit in regions[:-1]:
        n = sum(1 for r in rows if r["regions"] & bit)
        if n > REGION_ROWS_MAX:
            errors.append(f"region {bit} lists {n} rows, at most {REGION_ROWS_MAX}")
    for r in rows:
        if r["regions"] & ~0x3F:
            errors.append(f"{r['id']}: region bits {r['regions']} past the six regions")
        if len(r["cities"]) > 36:
            errors.append(f"{r['id']}: cities {len(r['cities'])} characters, at most 36")

    berlin = ids.index("Europe/Berlin")
    if find != [berlin, berlin, -1, -1]:
        errors.append(f"timeZoneFindId/Posix answer {find}, expected [{berlin}, {berlin}, -1, -1]")
    tokyo = ids.index("Asia/Tokyo")
    want = [tokyo, berlin, tokyo, tokyo, 7, -1]
    if resolve != want:
        errors.append(f"timeZoneResolve answers {resolve}, expected {want}")

    if errors:
        print("\n".join(errors))
        sys.exit(1)
    print(f"time zones: {len(rows)} rows cover {covered} of {len(ref)} tzdata zones, "
          f"{len(NO_ROW)} without a row on purpose")


if __name__ == "__main__":
    main()
