#include "drying_climate.h"

#include <Arduino.h>
#include <esp_heap_caps.h>
#include <math.h>
#include <stdio.h>

#include "hardware/sd_logger.h"
#include "services/climate_days.h"
#include "services/drying_climate_rules.h"
// Last on purpose: T() is a macro and ArduinoJson uses T as a template
// parameter, so lang.h has to come after anything that pulls it in.
#include "lang.h"

// The span the reminder screens summarise.
#define DRY_CLIMATE_RECENT_DAYS 30
// After a short flash read, how long the partial copy serves before the
// flash is read again: the traffic light asks for every spool drawn.
#define DRY_CLIMATE_RETRY_MS    60000UL

static ClimateDayRec *s_days = nullptr;
static uint16_t s_count = 0;
static bool s_loaded = false;
static uint32_t s_generation = 0;
static bool s_no_memory_logged = false;
static bool s_short_logged = false;
static uint32_t s_short_at_ms = 0;

// The kept days, read again when one was added since the last read.
static bool refresh() {
  if (s_generation == climateDaysGeneration()) {
    if (s_loaded) return true;
    if (s_short_logged && millis() - s_short_at_ms < DRY_CLIMATE_RETRY_MS) return true;
  }
  if (!s_days) {
    s_days = (ClimateDayRec *)heap_caps_malloc(CLIMATE_DAYS_CAPACITY * sizeof(ClimateDayRec), MALLOC_CAP_SPIRAM);
    if (!s_days) {
      if (!s_no_memory_logged) logSD("Drying: no memory for the climate days, counting calendar days");
      s_no_memory_logged = true;
      return false;
    }
  }
  bool complete = false;
  s_count = climateDaysRead(s_days, &complete);
  s_generation = climateDaysGeneration();
  // A short read is used this once but not kept: the next call reads again
  // rather than counting on a partial list until the next day is stored.
  s_loaded = complete;
  if (complete) logSDf("Drying: %u climate days loaded", (unsigned)s_count);
  else if (!s_short_logged) logSDf("Drying: %u climate days loaded, flash read incomplete", (unsigned)s_count);
  s_short_logged = !complete;
  s_short_at_ms = millis();
  return true;
}

int dryingClimateDays(int calendar_days) {
  uint16_t today = 0;
  if (calendar_days <= 0 || !climateDayIndexToday(&today) || !refresh()) return calendar_days;
  const int from = (int)today - calendar_days;
  if (from < 0) return calendar_days;
  return dryClimateRoundDays(dryClimateEffectiveDays(s_days, s_count, (uint16_t)from, today));
}

bool dryingClimateRecent(uint16_t span, float *rh_mean, float *factor) {
  uint16_t today = 0;
  if (!climateDayIndexToday(&today) || !refresh() || today < span) return false;
  const uint16_t from = today - span;
  float rh = 0.0f, f = 0.0f;
  uint16_t n = 0;
  for (uint16_t i = 0; i < s_count; i++) {
    const ClimateDayRec &r = s_days[i];
    if (r.day < from || r.day >= today || !dryClimateMeasured(r)) continue;
    rh += r.rh_mean / CLIMATE_DAY_CENTI;
    f += dryClimateDayFactor(r);
    n++;
  }
  if (!n) return false;
  *rh_mean = rh / n;
  *factor = f / n;
  return true;
}

void dryingClimateRecentText(char *out, size_t len) {
  float rh = 0.0f, factor = 1.0f;
  if (!dryingClimateRecent(DRY_CLIMATE_RECENT_DAYS, &rh, &factor)) {
    copyT(out, len, STR_W_DRY_CLIMATE_NO_DAYS);
    return;
  }
  snprintf(out, len, T(STR_W_DRY_CLIMATE_RECENT_FMT), (int)lroundf(rh), factor);
}
