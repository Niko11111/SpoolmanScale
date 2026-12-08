#include "services/fuel_text.h"

#include <stdio.h>

#include "services/climate_units.h"
#include "services/fuel_rules.h"
// Last on purpose: T() is a macro, see web_climate.cpp.
#include "lang.h"

int fuelFlowWord(FuelGaugeFlow flow) {
  switch (flow) {
    case FUEL_FLOW_CHARGING:    return STR_W_S_BAT_CHARGING;
    case FUEL_FLOW_DISCHARGING: return STR_W_S_BAT_DISCHARGING;
    case FUEL_FLOW_FULL:        return STR_W_S_BAT_FULL;
    default:                    return STR_W_S_BAT_RESTING;
  }
}

bool fuelLineTime(const FuelGaugeDetail &d, FuelLine *out) {
  if (d.flow == FUEL_FLOW_CHARGING && d.to_full_min >= 0) {
    out->key = STR_W_R_BAT_TO_FULL;
    fuelMinutesText(out->value, sizeof(out->value), d.to_full_min);
    return true;
  }
  out->key = STR_W_R_BAT_TO_EMPTY;
  if (d.flow == FUEL_FLOW_DISCHARGING && d.to_empty_min >= 0) {
    fuelMinutesText(out->value, sizeof(out->value), d.to_empty_min);
    return true;
  }
  snprintf(out->value, sizeof(out->value), "-");
  return false;
}

void fuelLineVoltage(const FuelGaugeDetail &d, FuelLine *out) {
  out->key = STR_W_R_BAT_VOLTAGE;
  snprintf(out->value, sizeof(out->value), "%.2f V", d.volts);
}

void fuelLineRate(const FuelGaugeDetail &d, FuelLine *out) {
  out->key = STR_W_R_BAT_RATE;
  snprintf(out->value, sizeof(out->value), "%+.1f %%/h", d.rate_pct_h);
}

void fuelLineCurrent(const FuelGaugeDetail &d, FuelLine *out) {
  // The gauge's own average: the instant value jumps with every backlight
  // and radio burst, and the times are worked out from the average anyway.
  out->key = STR_W_R_BAT_CURRENT;
  snprintf(out->value, sizeof(out->value), "%d mA", (int)d.avg_current_ma);
}

void fuelLineTemp(const FuelGaugeDetail &d, FuelLine *out) {
  out->key = STR_W_R_BAT_TEMP;
  snprintf(out->value, sizeof(out->value), "%.1f %s", climateShowTemp(d.temp_c), climateUnit());
}

void fuelLineHealth(const FuelGaugeDetail &d, FuelLine *out) {
  out->key = STR_W_R_BAT_HEALTH;
  snprintf(out->value, sizeof(out->value), T(STR_W_S_BAT_HEALTH), d.health_pct, d.cycles);
}

bool fuelLineRemaining(const FuelGaugeDetail &d, FuelLine *out) {
  out->key = STR_W_R_BAT_REMAINING;
  if (d.full_mah <= 0) return false;
  snprintf(out->value, sizeof(out->value), T(STR_W_S_BAT_MAH_OF), d.remaining_mah, d.full_mah);
  return true;
}
