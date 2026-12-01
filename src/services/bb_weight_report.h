#pragma once

// When the scale tells BamBuddy its live weight again: once the load moved by
// a few grams, or once it settled or started moving without changing weight.
// Reporting only on movement left BamBuddy's scale page on "Settling..." for a
// spool that came to rest within those few grams, because the last report it
// got still said stable:false (BamBuddy fixed the same in its own daemon, #3691).

#include <math.h>

#define BB_WEIGHT_MIN_DELTA_G 2.0f

static inline bool bbWeightReportDue(float weight_g, float last_weight_g,
                                     bool stable, bool last_stable) {
  if (fabsf(weight_g - last_weight_g) >= BB_WEIGHT_MIN_DELTA_G) return true;
  return stable != last_stable;
}
