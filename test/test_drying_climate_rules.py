"""Compile the production rules for the room climate in the drying reminder
and read the decisions back: the humidity factor and its bounds, days
without a measurement counting as one, the effective days over a range, and
which spools the climate applies to (services/drying_climate_rules.h)."""
import subprocess
import tempfile
from pathlib import Path

root = Path(__file__).parents[1]
source = r"""
#include "services/drying_climate_rules.h"
#include <cassert>
#include <cmath>

static bool near(float a, float b) { return std::fabs(a - b) < 0.001f; }

static ClimateDayRec day(uint16_t d, uint16_t minutes, float rh) {
  ClimateDayRec r{};
  r.day = d;
  r.minutes = minutes;
  r.rh_mean = (uint16_t)(rh * 100.0f + 0.5f);
  return r;
}

int main() {
  // The factor: 50 % is one day, linear around it, bounded.
  assert(near(dryClimateFactor(50.0f), 1.0f));
  assert(near(dryClimateFactor(60.0f), 1.2f));
  assert(near(dryClimateFactor(40.0f), 0.8f));
  assert(near(dryClimateFactor(20.0f), 0.5f));
  assert(near(dryClimateFactor(0.0f), 0.5f));
  assert(near(dryClimateFactor(100.0f), 2.0f));

  // A day with less than an hour of readings counts as one.
  assert(near(dryClimateDayFactor(day(1, 59, 80.0f)), 1.0f));
  assert(near(dryClimateDayFactor(day(1, 60, 80.0f)), 1.6f));

  // 90 days at 60 % count as 108: PETG's amber at 90 days comes after 75.
  ClimateDayRec wet[90];
  for (int i = 0; i < 90; i++) wet[i] = day((uint16_t)(20000 + i), 1440, 60.0f);
  assert(near(dryClimateEffectiveDays(wet, 90, 20000, 20090), 108.0f));
  assert(dryClimateRoundDays(dryClimateEffectiveDays(wet, 90, 20000, 20075)) == 90);

  // Days outside the range are ignored, missing days count as one.
  ClimateDayRec some[3] = { day(99, 1440, 80.0f), day(101, 1440, 40.0f), day(105, 1440, 80.0f) };
  // [100, 104): 100 missing, 101 at 0.8, 102 and 103 missing.
  assert(near(dryClimateEffectiveDays(some, 3, 100, 104), 3.8f));
  assert(near(dryClimateEffectiveDays(some, 3, 104, 104), 0.0f));
  assert(near(dryClimateEffectiveDays(some, 3, 104, 100), 0.0f));
  assert(near(dryClimateEffectiveDays(nullptr, 0, 0, 30), 30.0f));
  assert(dryClimateRoundDays(3.5f) == 4 && dryClimateRoundDays(3.49f) == 3);

  // Who it applies to.
  assert(!dryClimateApplies(false, DRY_MODE_MATERIAL, false));
  assert(dryClimateApplies(true, DRY_MODE_MATERIAL, false));
  assert(!dryClimateApplies(true, DRY_MODE_MATERIAL, true));    // airtight keeps its multiplier
  assert(dryClimateApplies(true, DRY_MODE_MANUAL, false));
  assert(dryClimateApplies(true, DRY_MODE_MANUAL, true));       // manual: every spool
  assert(!dryClimateApplies(true, 0, false));                   // reminder off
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
print("drying climate rules ok")
