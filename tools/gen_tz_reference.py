#!/usr/bin/env python3
"""Writes test/fixtures/tz/tz_reference.tsv from a tzdata zoneinfo folder.

The time zone table of the firmware (src/services/time_zones.cpp) is checked
against it by test/test_time_zones.py: every row against the zone it names,
and every inhabited zone of tzdata against the table. The file is generated
once per tzdata release and checked in, so CI judges against the same data
whatever tzdata its runner has.

Per zone of zone.tab: the POSIX string tzdata gives for the time after its
last listed change (the footer of the TZif file), and whether the changes
listed for the checked years agree with that string. They do not for zones
whose rules follow a lunar calendar (Morocco, Palestine): there the footer is
only tzdata's approximation and the test treats the zone as such.

  python3 tools/gen_tz_reference.py [/usr/share/zoneinfo]
"""
import calendar
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "test"))
import posix_tz  # noqa: E402

OUT = ROOT / "test" / "fixtures" / "tz" / "tz_reference.tsv"
# From the year after the one this was written in: a change of rules that
# already happened (British Columbia stayed on summer time in November 2026)
# leaves a listed change behind that the footer has no reason to repeat.
FIRST_YEAR = 2027
LAST_YEAR = 2036
TZIF_HEADER = struct.Struct(">4sc15x6l")


def _block_size(counts, time_size):
    isut, isstd, leap, timecnt, typecnt, charcnt = counts
    return (timecnt * time_size + timecnt + typecnt * 6 + charcnt
            + leap * (time_size + 4) + isstd + isut)


def read_tzif(path):
    """(explicit transitions [(utc, offset_after)], footer string)."""
    data = path.read_bytes()
    magic, version, *counts = TZIF_HEADER.unpack_from(data, 0)
    if magic != b"TZif" or version < b"2":
        raise SystemExit(f"{path}: not a TZif file of version 2 or later")
    pos = TZIF_HEADER.size + _block_size(counts, 4)
    _, _, *counts = TZIF_HEADER.unpack_from(data, pos)
    pos += TZIF_HEADER.size
    isut, isstd, leap, timecnt, typecnt, charcnt = counts
    times = struct.unpack_from(f">{timecnt}q", data, pos)
    pos += timecnt * 8
    idx = data[pos:pos + timecnt]
    pos += timecnt
    offsets = [struct.unpack_from(">lBB", data, pos + i * 6)[0] for i in range(typecnt)]
    pos += _block_size(counts, 8) - timecnt * 9
    footer = data[pos:].strip(b"\n").decode()
    return [(t, offsets[i]) for t, i in zip(times, idx)], footer


def agrees(explicit, footer):
    """Whether the listed changes inside the checked years are the footer's."""
    lo = calendar.timegm((FIRST_YEAR, 1, 1, 0, 0, 0))
    hi = calendar.timegm((LAST_YEAR + 1, 1, 1, 0, 0, 0))
    listed, before = [], None
    for t, off in explicit:
        # A change of name or of the DST flag alone moves no clock.
        if lo <= t < hi and off != before:
            listed.append((t, off))
        before = off
    if not listed:
        return True
    until = max(t for t, _ in listed)
    expected = [tr for tr in posix_tz.transitions(footer, FIRST_YEAR, LAST_YEAR)
                if lo <= tr[0] <= until]
    return listed == expected


def main():
    zoneinfo = Path(sys.argv[1] if len(sys.argv) > 1 else "/usr/share/zoneinfo")
    version = (zoneinfo / "+VERSION").read_text().strip() if (zoneinfo / "+VERSION").exists() else "?"
    rows = []
    for line in (zoneinfo / "zone.tab").read_text().splitlines():
        if line.startswith("#") or not line.strip():
            continue
        country, _, zone = line.split("\t")[:3]
        explicit, footer = read_tzif(zoneinfo / zone)
        rows.append((zone, country, footer, "yes" if agrees(explicit, footer) else "no"))
    rows.sort()
    OUT.parent.mkdir(parents=True, exist_ok=True)
    with OUT.open("w") as f:
        f.write(f"# tzdata {version}, written by tools/gen_tz_reference.py; "
                f"agrees = listed changes {FIRST_YEAR}-{LAST_YEAR} match the footer\n")
        f.write("zone\tcountry\tfooter\tagrees\n")
        for row in rows:
            f.write("\t".join(row) + "\n")
    print(f"{len(rows)} zones of tzdata {version} -> {OUT.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
