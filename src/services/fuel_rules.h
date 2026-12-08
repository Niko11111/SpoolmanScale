#pragma once

// Pure rules for the battery fuel gauges (hardware/fuel_gauge.cpp for the
// MAX17048, hardware/fuel_bq27z746.cpp for the TI BQ27Z746): which way the
// charge flows, whether a reading can be believed, and how long the cell
// lasts. No Arduino, no bus: test/test_fuel_rules.py compiles this file on
// the host.

#include <math.h>
#include <stdint.h>
#include <stdio.h>

#include "hardware/fuel_gauge.h"

// ---- BQ27Z746 ----------------------------------------------------------
// The standard data commands this firmware reads, from TI's Technical
// Reference Manual SLUUCW8 (section 16.1). Each is a 16-bit word, little
// endian, read from the lower code of its pair.
#define BQ_CMD_TEMPERATURE    0x06  // 0.1 K
#define BQ_CMD_VOLTAGE        0x08  // mV
#define BQ_CMD_BATTERY_STATUS 0x0A  // flags, see BQ_STATUS_*
#define BQ_CMD_CURRENT        0x0C  // mA, signed, positive while charging
#define BQ_CMD_REMAINING_MAH  0x10  // mAh
#define BQ_CMD_FULL_MAH       0x12  // mAh, what the gauge has learned
#define BQ_CMD_AVG_CURRENT    0x14  // mA, signed, filtered by the gauge
#define BQ_CMD_TIME_TO_EMPTY  0x16  // min, 65535 while not discharging
#define BQ_CMD_TIME_TO_FULL   0x18  // min, 65535 while not charging
#define BQ_CMD_CYCLE_COUNT    0x2A
#define BQ_CMD_RSOC           0x2C  // %
#define BQ_CMD_HEALTH         0x2E  // %
#define BQ_CMD_DESIGN_MAH     0x3C  // mAh, set by the module maker

// BatteryStatus() bits (SLUUCW8 16.1.6).
#define BQ_STATUS_FD   (1u << 4)   // fully discharged
#define BQ_STATUS_FC   (1u << 5)   // fully charged
#define BQ_STATUS_DSG  (1u << 6)   // discharging
#define BQ_STATUS_INIT (1u << 7)   // still initialising

// A time the gauge cannot give reads as all ones.
#define BQ_MINUTES_NONE 0xFFFFu
#define BQ_DECI_KELVIN_AT_0C 2731

// What a real one-cell pack can report. Outside this the answer at 0x55 is
// something else on the bus (a 24Cxx EEPROM sits anywhere in 0x50-0x57) or a
// read that never reached the chip (all ones).
#define BQ_SANE_MIN_MV       2000
#define BQ_SANE_MAX_MV       4800
#define BQ_SANE_MAX_PCT      100
#define BQ_SANE_MIN_DECI_K   2232   // -50 C
#define BQ_SANE_MAX_DECI_K   3732   // +100 C

// Average current that counts as charging or discharging. The module's
// charger ends at 60 mA, a scale on the cell draws a few hundred, so 20 mA
// is clear of both; once a direction is shown it holds down to 10 mA.
#define BQ_FLOW_ENTER_MA 20
#define BQ_FLOW_LEAVE_MA 10
// How many polls a new state other than charging must last before it shows.
#define FUEL_STATE_HOLD_POLLS 3

// The words one poll reads.
struct BqWords {
  uint16_t deci_kelvin;
  uint16_t millivolts;
  uint16_t status;
  int16_t current_ma;
  int16_t avg_current_ma;
  uint16_t remaining_mah;
  uint16_t full_mah;
  uint16_t to_empty_min;
  uint16_t to_full_min;
  uint16_t cycles;
  uint16_t rsoc_pct;
  uint16_t health_pct;
};

// INIT set means the gauge is still starting up (TRM 16.1.6: 1 = "Active"):
// its words are not settled, so they count as no answer yet.
inline bool bqWordsPlausible(const BqWords &w) {
  if (w.status & BQ_STATUS_INIT) return false;
  if (w.millivolts < BQ_SANE_MIN_MV || w.millivolts > BQ_SANE_MAX_MV) return false;
  if (w.rsoc_pct > BQ_SANE_MAX_PCT || w.health_pct > BQ_SANE_MAX_PCT) return false;
  return w.deci_kelvin >= BQ_SANE_MIN_DECI_K && w.deci_kelvin <= BQ_SANE_MAX_DECI_K;
}

inline float bqCelsius(uint16_t deci_kelvin) {
  return (float)((int)deci_kelvin - BQ_DECI_KELVIN_AT_0C) / 10.0f;
}

// Minutes, or -1 where the gauge has no estimate.
inline int bqMinutes(uint16_t raw) {
  return raw == BQ_MINUTES_NONE ? -1 : (int)raw;
}

// Which state the words ask for. Discharging wins over the full flag: the
// gauge keeps FC set for a while after the plug is pulled.
inline FuelGaugeFlow bqFlowWanted(int avg_ma, uint16_t status, FuelGaugeFlow shown) {
  const int out_at = (shown == FUEL_FLOW_DISCHARGING) ? BQ_FLOW_LEAVE_MA : BQ_FLOW_ENTER_MA;
  const int in_at  = (shown == FUEL_FLOW_CHARGING)    ? BQ_FLOW_LEAVE_MA : BQ_FLOW_ENTER_MA;
  if (avg_ma <= -out_at) return FUEL_FLOW_DISCHARGING;
  if (status & BQ_STATUS_FC) return FUEL_FLOW_FULL;
  if (avg_ma >= in_at) return FUEL_FLOW_CHARGING;
  return FUEL_FLOW_RESTING;
}

// ---- the hold before a state shows ----------------------------------------
// Used by the BQ27Z746. The MAX17048 keeps its own copy, heldFlow() in
// fuel_gauge.cpp, until a device test lets it move here.
// A state on its way to the screen. Charging shows at once, so the bolt
// follows the plug; any other change waits FUEL_STATE_HOLD_POLLS polls, so
// one odd sample does not clear it.
struct FuelFlowHold {
  FuelGaugeFlow shown;
  FuelGaugeFlow pending;
  uint8_t polls;
};

inline FuelGaugeFlow fuelFlowStep(FuelFlowHold *h, FuelGaugeFlow want) {
  if (want == FUEL_FLOW_CHARGING || want == h->shown) {
    h->shown = want;
    h->polls = 0;
    return want;
  }
  if (want != h->pending) {
    h->pending = want;
    h->polls = 1;
    return h->shown;
  }
  if (++h->polls < FUEL_STATE_HOLD_POLLS) return h->shown;
  h->polls = 0;
  h->shown = want;
  return want;
}

// The MAX17048 has no current, only a rate in %/h. The charge left divided
// by that rate is the time to empty, with no capacity needed: 60 % at
// -12 %/h is 5 h whatever the cell holds. Below min_rate the estimate is
// noise (a resting cell), and the answer is -1.
inline int fuelMinutesFromRate(float percent, float rate_pct_h, float min_rate) {
  if (!(rate_pct_h <= -min_rate) || !(rate_pct_h < 0) || percent <= 0) return -1;
  return (int)lroundf(percent / -rate_pct_h * 60.0f);
}

// A time in minutes as the status page and the battery popup show it:
// "7 h 11 min", or "45 min" under an hour.
#define FUEL_MIN_PER_HOUR 60
inline void fuelMinutesText(char *out, size_t n, int minutes) {
  if (minutes >= FUEL_MIN_PER_HOUR) {
    snprintf(out, n, "%d h %d min", minutes / FUEL_MIN_PER_HOUR, minutes % FUEL_MIN_PER_HOUR);
  } else {
    snprintf(out, n, "%d min", minutes);
  }
}

// The state as one word for the log and status.json, in English whatever the
// language: support reads both.
inline const char *fuelFlowName(FuelGaugeFlow flow) {
  switch (flow) {
    case FUEL_FLOW_CHARGING:    return "charging";
    case FUEL_FLOW_DISCHARGING: return "discharging";
    case FUEL_FLOW_FULL:        return "full";
    default:                    return "resting";
  }
}
