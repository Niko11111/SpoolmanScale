#pragma once

#include <stdint.h>

#include "services/climate_day_rules.h"

// ============================================================
//  ROOM CLIMATE IN THE DRYING REMINDER
//
//  The thresholds of the drying reminder are days at ordinary room air. With
//  the room climate counted in, every day since a spool's drying counts with
//  the humidity it had: 50 % as one day, 60 % as 1.2, 40 % as 0.8, bounded
//  to half a day and two days. A day without a measurement - before the
//  sensor, or the scale was off - counts as one, so a spool dried before the
//  sensor came only shifts as measured days pile up.
//
//  Only for spools in the room air: in the material mode a material stored
//  airtight keeps its own multiplier and no climate; in the manual mode
//  there is no such distinction and the switch is the statement.
// ============================================================

constexpr float    DRY_CLIMATE_RH_REF_PCT   = 50.0f;
constexpr float    DRY_CLIMATE_FACTOR_MIN   = 0.5f;
constexpr float    DRY_CLIMATE_FACTOR_MAX   = 2.0f;
// A day with less than an hour of readings says little about the room.
constexpr uint16_t DRY_CLIMATE_MIN_MINUTES  = 60;
// The reminder's modes, as stored under "dry_mode".
constexpr uint8_t  DRY_MODE_OFF             = 0;
constexpr uint8_t  DRY_MODE_MATERIAL        = 1;
constexpr uint8_t  DRY_MODE_MANUAL          = 2;
constexpr uint8_t  DRY_MODE_COUNT           = 3;

inline float dryClimateFactor(float rh_mean_pct) {
  const float f = rh_mean_pct / DRY_CLIMATE_RH_REF_PCT;
  if (f < DRY_CLIMATE_FACTOR_MIN) return DRY_CLIMATE_FACTOR_MIN;
  if (f > DRY_CLIMATE_FACTOR_MAX) return DRY_CLIMATE_FACTOR_MAX;
  return f;
}

inline bool dryClimateMeasured(const ClimateDayRec &r) {
  return r.minutes >= DRY_CLIMATE_MIN_MINUTES;
}

inline float dryClimateDayFactor(const ClimateDayRec &r) {
  return dryClimateMeasured(r) ? dryClimateFactor(r.rh_mean / CLIMATE_DAY_CENTI) : 1.0f;
}

// The calendar days [from, to) as they count: one each, plus what the kept
// days among them differ from one. `days` in any order.
inline float dryClimateEffectiveDays(const ClimateDayRec *days, uint16_t n, uint16_t from, uint16_t to) {
  if (to <= from) return 0.0f;
  float sum = (float)(to - from);
  for (uint16_t i = 0; i < n; i++) {
    if (days[i].day >= from && days[i].day < to) sum += dryClimateDayFactor(days[i]) - 1.0f;
  }
  return sum;
}

inline int dryClimateRoundDays(float days) {
  return (int)(days + 0.5f);
}

// Whether the climate counts for a spool: the switch is on, and in the
// material mode the material is not stored airtight.
inline bool dryClimateApplies(bool switch_on, uint8_t mode, bool sealed) {
  if (!switch_on) return false;
  if (mode == DRY_MODE_MANUAL) return true;
  return mode == DRY_MODE_MATERIAL && !sealed;
}
