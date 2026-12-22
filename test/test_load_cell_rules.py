"""Compile the production load cell rules and read the decisions back: no
cell set never warns, the notice starts at the rated load, writing stops only
above 120 % (135 % on a 1 kg cell), and the hysteresis holds a state until the load has clearly left
it, in both directions (services/load_cell_rules.h, issue #116)."""
import subprocess
import tempfile
from pathlib import Path

root = Path(__file__).parents[1]
source = r"""
#include "services/load_cell_rules.h"
#include <cassert>
#include <cmath>
#include <initializer_list>

static LoadCellState from_ok(float g, uint16_t kg) { return loadCellState(g, kg, LOAD_OK); }

int main() {
  // The options: index 0 is "not set", the rest the sizes the YZC-133 comes in.
  assert(loadCellKgOf(LOAD_CELL_NOT_SET) == 0);
  assert(loadCellKgOf(1) == 1 && loadCellKgOf(2) == 2 && loadCellKgOf(3) == 3);
  assert(loadCellKgOf(4) == 5 && loadCellKgOf(5) == 10 && loadCellKgOf(6) == 20);
  // The size the picker marks as the build guide's is one of the choices.
  bool recommended_listed = false;
  for (uint8_t v = 0; v < LOAD_CELL_OPTION_COUNT; v++)
    if (loadCellKgOf(v) == LOAD_CELL_RECOMMENDED_KG) recommended_listed = true;
  assert(recommended_listed);
  // A byte past the list, from NVS of a later firmware, reads as not set.
  assert(loadCellKgOf(LOAD_CELL_OPTION_COUNT) == 0);
  assert(loadCellKgOf(255) == 0);

  // The kept peak: a step of 50 g over the stored one, and not twice in 10 s.
  assert(!loadPeakWorthStoring(49.0f, 0.0f, UINT32_MAX));
  assert(loadPeakWorthStoring(50.0f, 0.0f, UINT32_MAX));
  assert(!loadPeakWorthStoring(1249.0f, 1200.0f, UINT32_MAX));
  assert(loadPeakWorthStoring(1250.0f, 1200.0f, LOAD_PEAK_WRITE_GAP_MS));
  assert(!loadPeakWorthStoring(1900.0f, 1200.0f, LOAD_PEAK_WRITE_GAP_MS - 1));
  assert(!loadPeakWorthStoring(NAN, 0.0f, UINT32_MAX));
  assert(!loadPeakWorthStoring(-300.0f, 0.0f, UINT32_MAX));
  // The ring walk: the step of the feed counter, capped at what the ring
  // holds, across a counter that wrapped; and the index behind `next`.
  assert(loadPeakFreshReadings(10, 9, 8) == 1);
  assert(loadPeakFreshReadings(10, 10, 8) == 0);
  assert(loadPeakFreshReadings(30, 10, 8) == 8);
  assert(loadPeakFreshReadings(5, 2, 3) == 3);
  assert(loadPeakFreshReadings(2, 2, 0) == 0);
  assert(loadPeakFreshReadings(1u, 0xFFFFFFFFu, 8) == 2);
  assert(loadPeakRingIndex(3, 1, 8) == 2);
  assert(loadPeakRingIndex(0, 1, 8) == 7);
  assert(loadPeakRingIndex(0, 8, 8) == 0);
  assert(loadPeakRingIndex(2, 3, 8) == 7);

  // A single reading never counts on its own: the lower of two in a row does.
  assert(loadPeakHeldG(1000.0f, 2500.0f) == 1000.0f);
  assert(loadPeakHeldG(2480.0f, 2500.0f) == 2480.0f);
  assert(loadPeakHeldG(2500.0f, 900.0f) == 900.0f);
  // A recalibration keeps the peak within 5 %, voids it beyond, either sign.
  assert(!loadPeakVoidedByFactor(420.0f, 430.0f));
  assert(loadPeakVoidedByFactor(420.0f, 840.0f));
  assert(loadPeakVoidedByFactor(420.0f, 380.0f));
  assert(!loadPeakVoidedByFactor(-420.0f, -425.0f));
  assert(loadPeakVoidedByFactor(420.0f, -420.0f));
  assert(loadPeakVoidedByFactor(0.0f, 420.0f));

  // Not set: never anything, whatever lies on the pad.
  for (float g : {0.0f, 999.0f, 2500.0f, 50000.0f})
    for (LoadCellState prev : {LOAD_OK, LOAD_NOTICE, LOAD_OVER})
      assert(loadCellState(g, 0, prev) == LOAD_OK);

  // Every size, exactly at and around its limits, coming from OK.
  for (uint8_t opt = 1; opt < LOAD_CELL_OPTION_COUNT; opt++) {
    const uint16_t kg = loadCellKgOf(opt);
    const float rated = kg * 1000.0f;
    // Exact in float, as the header computes it: 120 %, 135 % on 1 kg.
    const float over  = kg * (kg == 1 ? 1350.0f : 1200.0f);
    assert(from_ok(rated - 1.0f, kg) == LOAD_OK);
    assert(from_ok(rated, kg) == LOAD_NOTICE);          // "from 100 %" includes it
    assert(from_ok(rated + 1.0f, kg) == LOAD_NOTICE);
    assert(from_ok(over, kg) == LOAD_NOTICE);           // "above" does not
    assert(from_ok(over + 1.0f, kg) == LOAD_OVER);
    assert(mayWriteWeight(from_ok(over, kg)));
    assert(!mayWriteWeight(from_ok(over + 1.0f, kg)));
  }

  // Hysteresis on a 2 kg cell: the band is 2 % of 2000 g, 40 g.
  const uint16_t kg2 = 2;
  // Up: a notice stays while the load hovers just under the rated load...
  assert(loadCellState(1999.0f, kg2, LOAD_NOTICE) == LOAD_NOTICE);
  assert(loadCellState(1960.0f, kg2, LOAD_NOTICE) == LOAD_NOTICE);
  // ...and ends once it is the band below.
  assert(loadCellState(1959.0f, kg2, LOAD_NOTICE) == LOAD_OK);
  // Out of range stays out of range until 40 g under 2400 g...
  assert(loadCellState(2400.0f, kg2, LOAD_OVER) == LOAD_OVER);
  assert(loadCellState(2361.0f, kg2, LOAD_OVER) == LOAD_OVER);
  // ...then drops to the notice, not straight to OK.
  assert(loadCellState(2360.0f, kg2, LOAD_OVER) == LOAD_NOTICE);
  // A spool lifted off a cell that was out of range ends everything at once.
  assert(loadCellState(0.0f, kg2, LOAD_OVER) == LOAD_OK);
  assert(loadCellState(500.0f, kg2, LOAD_OVER) == LOAD_OK);
  // The band does not reach up: coming from OK, 2399 g is a notice, not over.
  assert(loadCellState(2399.0f, kg2, LOAD_OK) == LOAD_NOTICE);
  assert(loadCellState(2399.0f, kg2, LOAD_NOTICE) == LOAD_NOTICE);
  // And a reading that wobbles across 120 % by a few grams does not flap.
  LoadCellState s = LOAD_OK;
  for (float g : {2395.0f, 2405.0f, 2398.0f, 2402.0f, 2390.0f, 2370.0f}) {
    s = loadCellState(g, kg2, s);
    if (g > 2400.0f) assert(s == LOAD_OVER);
  }
  assert(s == LOAD_OVER);

  // The 2 kg spool on the recommended 2 kg cell (Nikolai's objection): the
  // notice shows, nothing is blocked, up to the safe overload of 2400 g.
  for (float g : {2300.0f, 2350.0f, 2400.0f}) {
    assert(from_ok(g, kg2) == LOAD_NOTICE);
    assert(mayWriteWeight(from_ok(g, kg2)));
  }
  // Past 120 % the datasheet's limit wins, a 2 kg spool on a heavy core too.
  assert(!mayWriteWeight(from_ok(2450.0f, kg2)));
  assert(!mayWriteWeight(from_ok(2500.0f, kg2)));

  // The 1 kg cell (Nikolai, 21.12.2026): a full 1 kg spool on a 250 g empty
  // spool is 125 %, noticed and saved; the block starts above 135 %.
  const uint16_t kg1 = 1;
  assert(loadOverPct(kg1) == 135.0f);
  assert(loadOverPct(kg2) == 120.0f);
  assert(loadOverPct(5) == 120.0f);
  for (float g : {1000.0f, 1250.0f, 1350.0f}) {
    assert(from_ok(g, kg1) == LOAD_NOTICE);
    assert(mayWriteWeight(from_ok(g, kg1)));
  }
  assert(from_ok(1360.0f, kg1) == LOAD_OVER);
  assert(!mayWriteWeight(from_ok(1360.0f, kg1)));
  // Its band works from its own limit: back below 135 % - 2 % only.
  assert(loadCellState(1340.0f, kg1, LOAD_OVER) == LOAD_OVER);
  assert(loadCellState(1320.0f, kg1, LOAD_OVER) == LOAD_NOTICE);

  // Nothing that is no evidence of a load blocks a working scale.
  assert(from_ok(-500.0f, kg2) == LOAD_OK);
  assert(loadCellState(-500.0f, kg2, LOAD_OVER) == LOAD_OK);
  assert(from_ok(NAN, kg2) == LOAD_OK);
  assert(from_ok(INFINITY, kg2) == LOAD_OK);
  assert(loadCellState(NAN, kg2, LOAD_OVER) == LOAD_OK);

  // A 1 kg cell with a full 1 kg spool on it (about 1.25 kg): noticed, saved
  // (out of range up to 21.12.2026, see the 1 kg block above).
  assert(from_ok(1250.0f, 1) == LOAD_NOTICE);
  // A 5 kg cell carries the same spool without a word.
  assert(from_ok(2500.0f, 5) == LOAD_OK);

  // The percentage for the log.
  assert(std::fabs(loadCellPercent(2400.0f, 2) - 120.0f) < 0.01f);
  assert(loadCellPercent(2400.0f, 0) == 0.0f);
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
print("load cell rules ok")
