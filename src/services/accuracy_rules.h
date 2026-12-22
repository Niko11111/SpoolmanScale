#pragma once

#include <stdint.h>

// ============================================================
//  ACCURACY SELF-TEST - the repeatability verdict
// ============================================================
//
// The manual "Check accuracy" flow asks the owner to put any object on the pad
// and lift it off again, five times. What comes out is the spread of the five
// readings and the zero the pad returns to. Only the spread is judged here:
// a load cell that rubs on the case gives a steady but different reading each
// time, and the spread is what makes that visible without a reference weight.
//
// The thresholds follow the load cell's rated capacity (issue #116): the same
// converter spreads its counts over a larger range on a bigger cell, so one
// count is more grams and the honest spread grows with it. They live here,
// beside the code that interprets them, so the host test
// (test/test_accuracy_rules.py) pins them.

enum AccuracyVerdict : uint8_t {
  ACCURACY_GOOD = 0,    // the scale repeats well
  ACCURACY_SLIGHT,      // a slight spread, check the clearance
  ACCURACY_LARGE,       // a large spread, check the mechanics
};

// How many times the object is placed and lifted (the issue: five).
#define ACCURACY_CYCLES 5
// The spread of the readings, in grams, that still reads as "repeats well" on
// a cell up to ACCURACY_BASE_CELL_KG.
#define ACCURACY_SPREAD_GOOD_G   1.0f
// Above this the spread reads as "large", on the same cells.
#define ACCURACY_SPREAD_LARGE_G  3.0f
// Up to this rated load the grams above hold as they are: the 2 kg cell the
// build guide recommends, and the 1 kg one, whose finer counts only make 1 g
// easier to keep. A larger cell scales both by its size over this one, so a
// 5 kg cell reads good up to 2.5 g and large above 7.5 g. Not set counts as
// the recommended 2 kg.
#define ACCURACY_BASE_CELL_KG    2

// How much looser than on the base cell the thresholds are for a cell of
// cell_kg (0 while not set).
inline float accuracyCellScale(uint16_t cell_kg) {
  if (cell_kg <= ACCURACY_BASE_CELL_KG) return 1.0f;
  return (float)cell_kg / (float)ACCURACY_BASE_CELL_KG;
}

// Classifies the spread of the readings, in grams, for a cell of cell_kg.
inline AccuracyVerdict accuracyVerdict(float spread_g, uint16_t cell_kg) {
  const float scale = accuracyCellScale(cell_kg);
  if (spread_g <= ACCURACY_SPREAD_GOOD_G * scale) return ACCURACY_GOOD;
  if (spread_g <= ACCURACY_SPREAD_LARGE_G * scale) return ACCURACY_SLIGHT;
  return ACCURACY_LARGE;
}

// The verdict of the whole test: the worse of the spread of the loaded
// readings and the spread of the zeros the pad came back to. A cell that rubs
// on the case can repeat its load well and still come back to a different
// zero each time.
inline AccuracyVerdict accuracyOverall(float load_spread_g, float zero_spread_g, uint16_t cell_kg) {
  const AccuracyVerdict load = accuracyVerdict(load_spread_g, cell_kg);
  const AccuracyVerdict zero = accuracyVerdict(zero_spread_g, cell_kg);
  return load > zero ? load : zero;
}

// Peak to peak spread of n readings: max - min. A negative reading counts as
// itself; only the repeatability matters, never the absolute value.
inline float accuracySpreadG(const float *r, uint8_t n) {
  if (n == 0) return 0.0f;
  float lo = r[0], hi = r[0];
  for (uint8_t i = 1; i < n; i++) {
    if (r[i] < lo) lo = r[i];
    if (r[i] > hi) hi = r[i];
  }
  return hi - lo;
}
