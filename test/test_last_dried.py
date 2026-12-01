"""Compile the production rule that reads a stored drying date and check the
shapes servers send (services/last_dried_rules.h)."""
import subprocess
import tempfile
from pathlib import Path

root = Path(__file__).parents[1]
source = r"""
#include "services/last_dried_rules.h"
#include <cassert>
#include <string>

static std::string utc(const char* raw) {
  char out[LAST_DRIED_ISO_MAX];
  lastDriedUtc(raw, out, sizeof(out));
  return out;
}

int main() {
  // Spoolman's extra value is JSON text: the quotes go, the date stays.
  assert(utc("\"2026-10-29T11:00:00Z\"") == "2026-10-29T11:00:00Z");

  // Spooly marks a spool never dried with the JSON text null (07.11.2026).
  // Shown as a date it read "null"; it means no date.
  assert(utc("null").empty());

  // Nothing stored, and the empty value the scale writes to clear one.
  assert(utc(nullptr).empty());
  assert(utc("").empty());
  assert(utc("\"\"").empty());

  // BamBuddy writes UTC without the Z; it gets one so the local day is right.
  assert(utc("2026-10-06T22:30:00") == "2026-10-06T22:30:00Z");

  // A zone that is named stays as it is, and so does a bare date.
  assert(utc("2026-10-06T22:30:00+02:00") == "2026-10-06T22:30:00+02:00");
  assert(utc("2026-10-06") == "2026-10-06");

  // A word that only starts like null is no empty value.
  assert(utc("nullx") == "nullx");

  // Later, to the second. The same instant as the scale writes it and as
  // FilaMan answers it is not later either way (as text, ".000Z" sorts
  // before "Z"), so a moved date is not moved again on the next scan.
  assert(!lastDriedLater("2026-09-17T21:18:49.000Z", "2026-09-17T21:18:49Z"));
  assert(!lastDriedLater("2026-09-17T21:18:49Z", "2026-09-17T21:18:49.000Z"));
  assert(lastDriedLater("2026-09-17T21:18:50.000Z", "2026-09-17T21:18:49Z"));
  assert(lastDriedLater("2026-09-18T00:00:00Z", "2026-09-17T23:59:59Z"));
  assert(!lastDriedLater("2026-09-16T23:59:59Z", "2026-09-17T00:00:00Z"));
  // Nothing is later than something, anything is later than nothing.
  assert(!lastDriedLater("", "2026-09-17T21:18:49Z"));
  assert(!lastDriedLater(nullptr, ""));
  assert(lastDriedLater("2026-09-17T21:18:49Z", ""));
  assert(lastDriedLater("2026-09-17T21:18:49Z", nullptr));
  // A bare date against a moment: only another day decides.
  assert(!lastDriedLater("2026-09-17", "2026-09-17T08:00:00Z"));
  assert(!lastDriedLater("2026-09-17T08:00:00Z", "2026-09-17"));
  assert(lastDriedLater("2026-09-18", "2026-09-17T08:00:00Z"));

  // A zone with an offset is the same instant as its UTC form, also across
  // midnight, so a moved date is not moved again.
  assert(!lastDriedLater("2026-10-06T23:30:00+02:00", "2026-10-06T21:30:00Z"));
  assert(!lastDriedLater("2026-10-07T00:30:00+02:00", "2026-10-06T22:30:00Z"));
  assert(lastDriedLater("2026-10-07T00:30:01+02:00", "2026-10-06T22:30:00Z"));
  assert(lastDriedLater("2026-10-06T20:00:00-03:00", "2026-10-06T22:30:00Z"));
  // Across a month and a year.
  assert(lastDriedLater("2027-01-01T00:00:00Z", "2026-12-31T23:59:59Z"));
  assert(lastDriedLater("2026-03-01T00:00:00Z", "2026-02-28T23:59:59Z"));
  // A word typed into the field is no date: never later, and any date beats it.
  assert(!lastDriedLater("yesterday", "2026-10-06T10:00:00Z"));
  assert(!lastDriedLater("2026-13-01T00:00:00Z", "2026-10-06T10:00:00Z"));
  assert(!lastDriedLater("2026-10-06T10:00:00+0200", "2026-10-05T10:00:00Z"));
  assert(lastDriedLater("2026-10-06T10:00:00Z", "junk"));

  // Only a date is cleaned out of custom_fields after a move.
  assert(lastDriedValid("2026-09-17T21:18:49.000Z"));
  assert(lastDriedValid("2026-09-17"));
  assert(lastDriedValid("2026-10-06T23:30:00+02:00"));
  assert(!lastDriedValid("yesterday"));
  assert(!lastDriedValid(""));
  assert(!lastDriedValid(nullptr));
  return 0;
}
"""

with tempfile.TemporaryDirectory() as tmp:
    src = Path(tmp) / "t.cpp"
    exe = Path(tmp) / "t"
    src.write_text(source)
    subprocess.check_call(["c++", "-std=c++17", "-Wall", "-Wextra", "-Werror",
                           f"-I{root / 'src'}", str(src), "-o", str(exe)])
    subprocess.check_call([str(exe)])

print("last dried: ok")
