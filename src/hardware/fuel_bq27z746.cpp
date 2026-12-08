#include "fuel_bq27z746.h"

#include <Arduino.h>
#include <Wire.h>
#include <math.h>
#include <stdlib.h>

#include "app/app_state.h"
#include "hardware/i2c_scan.h"
#include "hardware/sd_logger.h"
#include "services/fuel_rules.h"

// Unlike the MAX17048, this gauge counts the charge going in and out and
// measures the current, so it needs none of the guessing in fuel_gauge.cpp:
// the sign of the current says which way the charge flows, and the gauge
// sets its own fully-charged flag. It also learns the cell's capacity over
// one full charge and discharge; until then its capacity and times are
// estimates from the module maker's defaults.

#define BQ_MISS_LIMIT 3
// Two reads of a first answer, back to back, must agree this closely.
#define BQ_CONFIRM_MV  100
#define BQ_CONFIRM_PCT 1

static bool s_present = false;
static int s_percent = 0;
static FuelGaugeFlow s_flow = FUEL_FLOW_RESTING;
static FuelFlowHold s_hold = { FUEL_FLOW_RESTING, FUEL_FLOW_RESTING, 0 };
static uint8_t s_misses = 0;
static BqWords s_words = {};
static uint16_t s_design_mah = 0;
static bool s_foreign_logged = false;
// Something that is no gauge answered at 0x55 (an EEPROM, say). It is not
// asked again every 30 s, only on a forced look: boot and the bus rescan.
static bool s_foreign = false;

bool bqGaugePresent() { return s_present; }
int bqGaugePercent() { return s_percent; }
FuelGaugeFlow bqGaugeFlow() { return s_flow; }

static bool readWord(uint8_t cmd, uint16_t *out) {
  I2C_EXT.beginTransmission(I2C_ADDR_BQ27Z746);
  I2C_EXT.write(cmd);
  if (I2C_EXT.endTransmission(false) != 0) return false;
  if (I2C_EXT.requestFrom((int)I2C_ADDR_BQ27Z746, 2) != 2) return false;
  const uint8_t lo = I2C_EXT.read();
  const uint8_t hi = I2C_EXT.read();
  *out = (uint16_t)((hi << 8) | lo);
  return true;
}

static bool readWords(BqWords *w) {
  uint16_t current = 0;
  uint16_t avg = 0;
  const struct { uint8_t cmd; uint16_t *dst; } plan[] = {
    { BQ_CMD_TEMPERATURE,    &w->deci_kelvin },
    { BQ_CMD_VOLTAGE,        &w->millivolts },
    { BQ_CMD_BATTERY_STATUS, &w->status },
    { BQ_CMD_CURRENT,        &current },
    { BQ_CMD_REMAINING_MAH,  &w->remaining_mah },
    { BQ_CMD_FULL_MAH,       &w->full_mah },
    { BQ_CMD_AVG_CURRENT,    &avg },
    { BQ_CMD_TIME_TO_EMPTY,  &w->to_empty_min },
    { BQ_CMD_TIME_TO_FULL,   &w->to_full_min },
    { BQ_CMD_CYCLE_COUNT,    &w->cycles },
    { BQ_CMD_RSOC,           &w->rsoc_pct },
    { BQ_CMD_HEALTH,         &w->health_pct },
  };
  for (const auto &p : plan) {
    if (!readWord(p.cmd, p.dst)) return false;
  }
  w->current_ma = (int16_t)current;
  w->avg_current_ma = (int16_t)avg;
  return true;
}

// Something else can answer at 0x55, and a read that never reached the chip
// returns all ones; neither is shown as a battery. Said once per boot.
static bool readFirst(BqWords *w) {
  BqWords again = {};
  const bool ok = readWords(w) && bqWordsPlausible(*w) &&
                  readWords(&again) && bqWordsPlausible(again) &&
                  abs((int)again.millivolts - (int)w->millivolts) <= BQ_CONFIRM_MV &&
                  abs((int)again.rsoc_pct - (int)w->rsoc_pct) <= BQ_CONFIRM_PCT;
  if (!ok) s_foreign = true;
  if (!ok && !s_foreign_logged) {
    s_foreign_logged = true;
    logSDf("Fuel gauge: 0x%02X answers but reads as no BQ27Z746 (%u mV, %u%%, %u dK)",
           I2C_ADDR_BQ27Z746, w->millivolts, w->rsoc_pct, w->deci_kelvin);
  }
  return ok;
}

static bool markGone() {
  const bool was = s_present;
  s_present = false;
  s_percent = 0;
  s_flow = FUEL_FLOW_RESTING;
  s_misses = 0;
  if (was) logSD("Fuel gauge: BQ27Z746 gone");
  return was;
}

static void noteFound(const BqWords &w) {
  if (!readWord(BQ_CMD_DESIGN_MAH, &s_design_mah)) s_design_mah = 0;
  const FuelGaugeFlow want = bqFlowWanted(w.avg_current_ma, w.status, FUEL_FLOW_RESTING);
  s_hold = { want, want, 0 };
  logSDf("Fuel gauge: BQ27Z746 found, design %u mAh, full %u mAh, %u cycles, status 0x%04X",
         s_design_mah, w.full_mah, w.cycles, w.status);
}

static void logState(const BqWords &w, bool state_changed) {
  logSDf("%sFuel gauge: %.2f V, %u%%, %d mA (avg %d), %.1f C, %s",
         state_changed ? "" : "[verbose] ",
         w.millivolts / 1000.0f, w.rsoc_pct, w.current_ma, w.avg_current_ma,
         bqCelsius(w.deci_kelvin), fuelFlowName(s_flow));
}

bool bqGaugePoll(bool force) {
  if (!s_present && s_foreign && !force) return false;
  if (!s_present && !i2cPresent(I2C_EXT, I2C_ADDR_BQ27Z746)) return false;

  BqWords w = {};
  const bool ok = s_present ? (readWords(&w) && bqWordsPlausible(w)) : readFirst(&w);
  if (!ok) {
    if (!s_present || ++s_misses < BQ_MISS_LIMIT) return false;
    return markGone();
  }
  s_misses = 0;

  const bool first = !s_present;
  if (first) noteFound(w);
  const FuelGaugeFlow flow =
      fuelFlowStep(&s_hold, bqFlowWanted(w.avg_current_ma, w.status, s_hold.shown));
  const int percent = w.rsoc_pct;

  const bool state_changed = first || flow != s_flow;
  const bool changed = state_changed || percent != s_percent;
  s_present = true;
  s_percent = percent;
  s_flow = flow;
  s_words = w;
  // The state at every level; each percent step only at verbose.
  if (state_changed || (changed && sd_verbose)) logState(w, state_changed);
  return changed;
}

void bqGaugeDetail(FuelGaugeDetail *out) {
  const BqWords &w = s_words;
  out->chip = FUEL_CHIP_BQ27Z746;
  out->flow = s_flow;
  out->percent = s_percent;
  out->chip_percent = (float)w.rsoc_pct;
  out->volts = w.millivolts / 1000.0f;
  out->current_ma = (float)w.current_ma;
  out->avg_current_ma = (float)w.avg_current_ma;
  out->rate_pct_h = NAN;
  out->temp_c = bqCelsius(w.deci_kelvin);
  out->to_empty_min = bqMinutes(w.to_empty_min);
  out->to_full_min = bqMinutes(w.to_full_min);
  out->remaining_mah = w.remaining_mah;
  out->full_mah = w.full_mah;
  out->design_mah = s_design_mah ? (int)s_design_mah : -1;
  out->cycles = w.cycles;
  out->health_pct = w.health_pct;
}
