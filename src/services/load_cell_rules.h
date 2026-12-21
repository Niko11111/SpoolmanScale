#pragma once

#include <math.h>
#include <stdint.h>

// ============================================================
//  THE LOAD CELL'S RATED CAPACITY (issue #116)
//
//  The firmware is calibrated with a known weight, but nothing told it
//  how much the fitted cell may carry. The YZC-133 that BUILDING.md
//  recommends is sold as 1, 2, 3, 5, 10 and 20 kg with the same body,
//  and its datasheet gives a safe overload of 120 % and an ultimate one
//  of 150 %. Past the safe overload the beam can stay bent for good,
//  and every reading on the way there is outside the range the cell was
//  made to measure.
//
//  The limits are the maintainer's (Nikolai, 05.12.2026): a notice from
//  100 % of the rated load, and no weight written back above 120 %, or
//  135 % on a 1 kg cell (Nikolai, 21.12.2026, see loadOverPct()). A
//  full 2 kg spool with its empty spool weighs about 2.3 to 2.5 kg, so a
//  warning or a block below the rated load would have refused every
//  such spool on the recommended 2 kg cell.
//
//  Free of the device, so a host test can run it
//  (test/test_load_cell_rules.py). The firmware's side - where the load
//  comes from, the log, the banner and the write gate - is
//  services/load_cell.cpp.
// ============================================================

enum LoadCellState : uint8_t {
  LOAD_OK = 0,      // no cell set, or within the rated load
  LOAD_NOTICE,      // at or over the rated load: shown, still saved
  LOAD_OVER,        // over the safe overload: out of range, never written
};

// The choices of the setting, in the order the value is stored (an index,
// as every SET_ENUM of the settings table is). 0 is "not set", which is
// what every device has after the update: no notice and no block, exactly
// the behaviour from before.
constexpr uint8_t LOAD_CELL_OPTION_COUNT = 7;
constexpr uint8_t LOAD_CELL_NOT_SET = 0;
constexpr uint16_t LOAD_CELL_KG[LOAD_CELL_OPTION_COUNT] = { 0, 1, 2, 3, 5, 10, 20 };
// The cell BUILDING.md recommends; the picker marks it.
constexpr uint16_t LOAD_CELL_RECOMMENDED_KG = 2;

// Percent of the rated load. The notice starts at the rated load itself,
// the block above the datasheet's safe overload.
constexpr float LOAD_NOTICE_PCT = 100.0f;
constexpr float LOAD_OVER_PCT   = 120.0f;
// The 1 kg cell gets more room (Nikolai, 21.12.2026). A full 1 kg spool on
// its empty spool weighs 1.2 to 1.35 kg, so 120 % would refuse every one of
// them; the pad is not counted, it lay on the cell when the calibration took
// its zero. 135 % is still below the datasheet's ultimate overload of 150 %.
// The picker and the notice say the cell is too small for full spools.
constexpr uint16_t LOAD_CELL_SMALL_KG  = 1;
constexpr float    LOAD_OVER_PCT_SMALL = 135.0f;

// Above which share of the rated load a weight is out of range.
inline float loadOverPct(uint16_t cell_kg) {
  return cell_kg == LOAD_CELL_SMALL_KG ? LOAD_OVER_PCT_SMALL : LOAD_OVER_PCT;
}
// How far the load has to fall back below a limit before the state above it
// ends. A filtered reading still moves by a few grams next to a running
// printer, and a 2 kg spool sits right at a 2 kg cell's rated load: without
// the band the banner would come and go with every breath of the fan. 2 % of
// the rated load is 40 g on a 2 kg cell, well above that noise and well below
// anything a user would call a different spool.
constexpr float LOAD_HYSTERESIS_PCT = 2.0f;

constexpr float LOAD_GRAMS_PER_KG = 1000.0f;
constexpr float LOAD_PERCENT      = 100.0f;   // a share in percent

// The rated load in kg for a stored option, 0 for "not set". A value past the
// list - an NVS byte from a later firmware, say - reads as not set rather than
// as a guess.
inline uint16_t loadCellKgOf(uint8_t option) {
  return option < LOAD_CELL_OPTION_COUNT ? LOAD_CELL_KG[option] : 0;
}

inline float loadCellLimitG(uint16_t cell_kg, float pct) {
  return (float)cell_kg * LOAD_GRAMS_PER_KG * pct / LOAD_PERCENT;
}

// The state for a load of gross_g on a cell of cell_kg, given the state the
// last reading left. gross_g is what the cell physically carries (see
// loadCellGrossG() in services/load_cell.h), not the net weight on screen.
//
// Going up a limit counts at once; going back down only once the load is the
// hysteresis band below it. "From 100 %" includes the rated load itself,
// "above 120 %" does not include 120 % (135 % on a 1 kg cell, loadOverPct()).
//
// No cell, a reading that is not a number, or a load below zero (a tare taken
// with something on the pad, a swapped A+/A-) are all LOAD_OK: none of them is
// evidence of a load the cell cannot carry, and blocking on them would stop a
// scale that works.
inline LoadCellState loadCellState(float gross_g, uint16_t cell_kg, LoadCellState previous) {
  if (cell_kg == 0 || !isfinite(gross_g) || gross_g <= 0.0f) return LOAD_OK;

  const float notice_g = loadCellLimitG(cell_kg, LOAD_NOTICE_PCT);
  const float over_g   = loadCellLimitG(cell_kg, loadOverPct(cell_kg));
  const float band_g   = loadCellLimitG(cell_kg, LOAD_HYSTERESIS_PCT);

  if (gross_g > over_g) return LOAD_OVER;
  if (previous == LOAD_OVER && gross_g > over_g - band_g) return LOAD_OVER;
  if (gross_g >= notice_g) return LOAD_NOTICE;
  if (previous != LOAD_OK && gross_g >= notice_g - band_g) return LOAD_NOTICE;
  return LOAD_OK;
}

// The highest load the cell has carried is kept in NVS, as TheRentalScale
// keeps its cells' (trs_cell_log): what tells an overloaded cell from a
// faulty one later is how far it ever went. Stored in steps of 50 g and at
// most every 10 s, so a spool put down - whose calm average climbs over a
// second - is one write and not twenty, and a lifetime of spools a few
// hundred at most.
constexpr float    LOAD_PEAK_STEP_G       = 50.0f;
constexpr uint32_t LOAD_PEAK_WRITE_GAP_MS = 10000;
// The readings of the raw ring (hardware/scale_settle.h) that came in since
// the last pass: the feed counter's step, never more than the ring holds.
// Unsigned, so a counter that wrapped still gives the right step.
inline uint32_t loadPeakFreshReadings(uint32_t fed, uint32_t seen_fed, int ring_count) {
  const uint32_t fresh = fed - seen_fed;
  return fresh > (uint32_t)ring_count ? (uint32_t)ring_count : fresh;
}
// Where the reading `back` places behind the newest one sits, `back` from 1
// (the newest), in a ring of `size` whose next write goes to `next`.
inline int loadPeakRingIndex(int next, uint32_t back, int size) {
  return (next + size - (int)back) % size;
}

// A load counts once two readings in a row carried it, about 0.2 s on a
// NAU7802 or an RS485 cell: a hand pressing on the pad or a spool dropped on
// it is kept, one bad reading is not. The lower of the two is what held.
inline float loadPeakHeldG(float previous_g, float latest_g) {
  return previous_g < latest_g ? previous_g : latest_g;
}
// A new calibration whose factor differs this much from the old one says the
// old grams were wrong, and the peak weighed in them goes with them.
constexpr float    LOAD_PEAK_FACTOR_DRIFT = 0.05f;

// Whether a calibration from old_factor to new_factor voids the kept peak.
inline bool loadPeakVoidedByFactor(float old_factor, float new_factor) {
  if (!isfinite(old_factor) || !isfinite(new_factor) || old_factor == 0.0f) return true;
  return fabsf(new_factor / old_factor - 1.0f) > LOAD_PEAK_FACTOR_DRIFT;
}

// Whether the highest load seen is worth storing over the one stored.
// since_write_ms: since the last write, UINT32_MAX when none this boot.
inline bool loadPeakWorthStoring(float seen_g, float stored_g, uint32_t since_write_ms) {
  if (!isfinite(seen_g) || seen_g < stored_g + LOAD_PEAK_STEP_G) return false;
  return since_write_ms >= LOAD_PEAK_WRITE_GAP_MS;
}

// Whether a weight read in this state may go to a backend. The notice still
// saves: the reading is at the edge of the range, not outside it, and a full
// 2 kg spool on a 2 kg cell has to keep working.
inline bool mayWriteWeight(LoadCellState state) {
  return state != LOAD_OVER;
}

// The load in percent of the rated load, for the log. 0 without a cell.
inline float loadCellPercent(float gross_g, uint16_t cell_kg) {
  if (cell_kg == 0) return 0.0f;
  return gross_g * LOAD_PERCENT / ((float)cell_kg * LOAD_GRAMS_PER_KG);
}
