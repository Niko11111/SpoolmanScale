"""Compile the production per-day climate rules and read the decisions back:
calendar dates become day numbers, a day collects its readings, a record
survives encode and decode, and an erased, broken or foreign slot is refused
(services/climate_day_rules.h)."""
import subprocess
import tempfile
from pathlib import Path

root = Path(__file__).parents[1]
source = r"""
#include "services/climate_day_rules.h"
#include <cassert>

int main() {
  // Day numbers: the epoch, a leap day, the turn of a year, and far ahead.
  assert(climateDayIndex(1970, 1, 1) == 0);
  assert(climateDayIndex(2026, 12, 1) == 20788);
  assert(climateDayIndex(2028, 2, 29) + 1 == climateDayIndex(2028, 3, 1));
  assert(climateDayIndex(2026, 12, 31) + 1 == climateDayIndex(2027, 1, 1));
  assert(climateDayIndex(2100, 3, 1) - climateDayIndex(2100, 2, 28) == 1);   // 2100 is no leap year

  // A day of three readings.
  ClimateDayAcc a;
  climateDayStart(&a, 20788);
  climateDayAdd(&a, 21.0f, 50.0f);
  climateDayAdd(&a, 23.0f, 60.0f);
  climateDayAdd(&a, -1.5f, 40.0f);
  const ClimateDayRec r = climateDayClose(a);
  assert(r.day == 20788 && r.minutes == 3);
  assert(r.t_mean_c == 1417);   // 42.5 / 3 = 14.1667
  assert(r.t_min_c == -150 && r.t_max_c == 2300);
  assert(r.rh_mean == 5000 && r.rh_max == 6000);

  // Encode and decode give the same record back.
  uint8_t buf[CLIMATE_DAY_REC_BYTES];
  climateDayEncode(r, buf);
  ClimateDayRec back{};
  assert(climateDayDecode(buf, &back));
  assert(back.day == r.day && back.minutes == r.minutes && back.t_mean_c == r.t_mean_c);
  assert(back.t_min_c == -150 && back.t_max_c == 2300 && back.rh_mean == 5000 && back.rh_max == 6000);

  // A flipped bit, a foreign layout and erased flash are refused.
  buf[11] ^= 0x04;
  assert(!climateDayDecode(buf, &back));
  buf[11] ^= 0x04;
  buf[14] = CLIMATE_DAY_VERSION + 1;
  assert(!climateDayDecode(buf, &back));
  uint8_t erased[CLIMATE_DAY_REC_BYTES];
  for (uint8_t &b : erased) b = 0xFF;
  assert(!climateDayDecode(erased, &back));
  return 0;
}
"""

with tempfile.TemporaryDirectory() as tmp:
    cpp = Path(tmp) / "test.cpp"
    binary = Path(tmp) / "test"
    cpp.write_text(source, encoding="utf-8")
    subprocess.run(["c++", "-std=c++17", "-Wall", "-Wextra", "-Werror", "-I", str(root / "src"),
                    str(cpp), "-o", str(binary)], check=True)
    subprocess.run([str(binary)], check=True)
print("climate day rules ok")
