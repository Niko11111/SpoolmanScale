#pragma once

#include <ArduinoJson.h>

// How much filament a spool starts with when neither it nor its filament
// says so.
#define SPOOL_INITIAL_DEFAULT_G 1000.0f

// How much filament this spool started with, in grams: measured for this
// spool, else the nominal weight of its filament type, else the default. Why
// in that order: resolveInitial() in ui/spoolman_lookup.cpp. No state, from
// any task.
static inline float spoolInitial(JsonVariantConst spool) {
  float w = spool["initial_weight"] | 0.0f;
  if (w > 0) return w;
  w = spool["filament"]["weight"] | 0.0f;
  return w > 0 ? w : SPOOL_INITIAL_DEFAULT_G;
}
