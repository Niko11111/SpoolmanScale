#include "ui/scale_lift_watch.h"

#include <Arduino.h>
#include <math.h>

#include "app/app_state.h"
#include "app/spool_hold.h"
#include "app_config.h"
#include "services/user_options.h"

// What a hold time of 0 s still waits: one reading that dips is no lift.
#define SLW_HOLD0_MS 1000UL

bool scaleLiftWatchTick(ScaleLiftWatch& w, bool watching) {
  if (!watching) {
    w = ScaleLiftWatch{};
    return false;
  }
  // Without a load cell nothing tells; the flow's own buttons close it.
  if (!g_scale_fitted) return false;
  if (scale_weight_g >= ID_SPOOL_LOAD_MIN_G) {
    w.peak_g    = fmaxf(w.peak_g, scale_weight_g);
    w.lifted_ms = 0;
    return false;
  }
  if (w.peak_g < ID_SPOOL_LOAD_MIN_G) return false;   // never carried a spool
  if (!w.lifted_ms) w.lifted_ms = millis();
  const unsigned long hold = spoolHoldTimeoutMs();
  const unsigned long wait = hold ? hold : SLW_HOLD0_MS;
  if (millis() - w.lifted_ms < wait) return false;
  w = ScaleLiftWatch{};
  return true;
}
