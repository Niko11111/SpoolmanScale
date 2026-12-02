#include "auto_weight_state.h"

bool g_auto_weight = false;
bool g_auto_loc_popup = false;
bool g_auto_tare = AUTO_TARE_DEFAULT;
float auto_weight_last_val = -9999.0f;
unsigned long auto_weight_stable_ms = 0;
bool auto_weight_done = false;

float autoWeightPadBar(float spool_weight_g) {
  float bar = spool_weight_g * AUTO_WEIGHT_SPOOL_BAR_SHARE;
  if (bar > AUTO_WEIGHT_SPOOL_BAR_MAX_G) bar = AUTO_WEIGHT_SPOOL_BAR_MAX_G;
  // Written so that a NaN spool weight falls back to the floor too.
  if (!(bar >= AUTO_WEIGHT_EMPTY_PAD_G)) bar = AUTO_WEIGHT_EMPTY_PAD_G;
  return bar;
}

bool autoWeightPadTooLight(float grams, float spool_weight_g) {
  return grams < autoWeightPadBar(spool_weight_g);
}
