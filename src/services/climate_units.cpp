#include "climate_units.h"

#include "hardware/sd_logger.h"
#include "services/climate_rules.h"
#include "services/prefs_store.h"

#define CLIMATE_PREF_FAHRENHEIT "clim_f"

static bool s_loaded = false;
static bool s_fahrenheit = false;

bool climateFahrenheit() {
  if (!s_loaded) {
    s_loaded = true;
    s_fahrenheit = prefsGetBool(CLIMATE_PREF_FAHRENHEIT, false);
  }
  return s_fahrenheit;
}

void climateSetFahrenheit(bool on) {
  s_loaded = true;
  if (s_fahrenheit == on) return;
  s_fahrenheit = on;
  prefsPutBool(CLIMATE_PREF_FAHRENHEIT, on);
  logSDf("Climate: room temperature in %s", on ? "Fahrenheit" : "Celsius");
}

float climateShowTemp(float temp_c) {
  return climateFahrenheit() ? climateCtoF(temp_c) : temp_c;
}

float climateShowSpan(float span_c) {
  return climateFahrenheit() ? climateSpanCtoF(span_c) : span_c;
}

const char *climateUnit() {
  return climateFahrenheit() ? "\xC2\xB0" "F" : "\xC2\xB0" "C";
}
