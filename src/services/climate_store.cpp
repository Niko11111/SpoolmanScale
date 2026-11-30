#include "climate_store.h"

static ClimateSmooth s_smooth = { false, 0, 0 };
// Zero-initialised as a static, which is the empty history.
static ClimateHistory s_history;

void climateStoreAdd(float temp_c, float rh_pct, uint32_t now_ms) {
  climateSmoothAdd(&s_smooth, temp_c, rh_pct);
  climateHistoryAdd(&s_history, temp_c, rh_pct, now_ms);
}

void climateStoreRestartSmoothing() {
  climateSmoothReset(&s_smooth);
}

bool climateStoreSmoothed(float *temp_c, float *rh_pct) {
  if (!s_smooth.ready) return false;
  *temp_c = s_smooth.temp_c;
  *rh_pct = s_smooth.rh_pct;
  return true;
}

const ClimateHistory &climateStoreHistory() {
  return s_history;
}
