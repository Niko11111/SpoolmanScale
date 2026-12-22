#include "services/load_cell.h"

#include <Arduino.h>
#include <math.h>
#include <string.h>

#include "app/app_state.h"
#include "app/deferred_actions.h"
#include "app_config.h"
#include "hardware/scale.h"
#include "hardware/scale_state.h"
#include "hardware/sd_logger.h"
#include "services/prefs_store.h"
#include "services/user_options.h"
// Last, as everywhere: T() is a macro and collides with ArduinoJson's
// template parameter.
#include "lang.h"

// The NVS key of the calibration's zero. Internal state, like zero_offset
// beside it (tools/settings_sides.tsv).
#define LOAD_CAL_ZERO_KEY "cal_zero"
// The converter the zero was taken with, by scaleHardwareName(): counts of a
// NAU7802 mean nothing to an RS485 cell's milligrams.
#define LOAD_CAL_ZERO_ADC_KEY "cal_zero_adc"
// The highest load the cell has carried, whole grams. Internal state as well.
#define LOAD_PEAK_KEY "cell_peak"

uint8_t g_load_cell = LOAD_CELL_NOT_SET;

// Unknown until a calibration has run under this firmware: a device calibrated
// before it stored only the tare's zero, and that one may hold a load.
static bool    s_cal_zero_known = false;
static int32_t s_cal_zero       = 0;
static char    s_cal_zero_adc[12] = "";   // empty: taken before the key existed

static LoadCellState s_state    = LOAD_OK;
static float         s_gross_g  = 0.0f;   // the last reading, as the cell carries it
static float         s_peak_g   = 0.0f;   // the highest since the state left OK
static bool          s_refused  = false;

// The highest load ever: as stored, and as seen since boot (never below it).
static float    s_peak_stored_g  = 0.0f;
static float    s_peak_seen_g    = 0.0f;
static bool     s_peak_written   = false;   // this boot
static uint32_t s_peak_written_ms = 0;

uint16_t loadCellKg() { return loadCellKgOf(g_load_cell); }

// The unit goes through the table like every caption, even though it reads
// the same in all three languages.
void loadCellOptionName(uint8_t option, char *out, size_t out_size) {
  const uint16_t kg = loadCellKgOf(option);
  if (kg == 0) copyT(out, out_size, STR_LOAD_CELL_NOT_SET);
  else snprintf(out, out_size, T(STR_LOAD_CELL_KG), (unsigned)kg);
}

void loadCellSaveCalZero(int32_t raw) {
  s_cal_zero       = raw;
  s_cal_zero_known = true;
  snprintf(s_cal_zero_adc, sizeof(s_cal_zero_adc), "%s", scaleHardwareName());
  if (!prefsPutInt(LOAD_CAL_ZERO_KEY, raw) ||
      !prefsPutString(LOAD_CAL_ZERO_ADC_KEY, s_cal_zero_adc)) {
    logSD("Load cell: calibration zero could not be stored, the tare's zero stands in");
  }
}

void loadCellLoadCalZero() {
  s_cal_zero_known = prefsHasKey(LOAD_CAL_ZERO_KEY);
  s_cal_zero       = s_cal_zero_known ? prefsGetInt(LOAD_CAL_ZERO_KEY, 0) : 0;
  snprintf(s_cal_zero_adc, sizeof(s_cal_zero_adc), "%s",
           prefsGetString(LOAD_CAL_ZERO_ADC_KEY, "").c_str());
}

void loadCellForgetCalZero() {
  prefsRemoveKey(LOAD_CAL_ZERO_KEY);
  prefsRemoveKey(LOAD_CAL_ZERO_ADC_KEY);
  s_cal_zero_known  = false;
  s_cal_zero        = 0;
  s_cal_zero_adc[0] = '\0';
}

// The calibration's zero, if it was taken with the converter fitted now. Asked
// at use and not at boot: loadPrefs() runs before the scale is probed.
static bool calZeroValid() {
  if (!s_cal_zero_known) return false;
  return !s_cal_zero_adc[0] || strcmp(s_cal_zero_adc, scaleHardwareName()) == 0;
}

// A factor of 1000 is the factory value and means "not calibrated"
// (services/cal_factor_rules.h): grams from it are counts divided by a guess,
// and no limit can be judged on them. Not on an RS485 cell, which reads
// milligrams: there 1000 is grams already, as the fast strand reads it too
// (hardware/scale_state.cpp).
static bool calibrated() {
  if (fabsf(cal_factor) < CAL_FACTOR_MIN) return false;
  return cal_factor != CAL_FACTOR_DEFAULT || !scaleHardwareNeedsFactor();
}

void loadCellLoadPeak() {
  s_peak_stored_g = (float)prefsGetInt(LOAD_PEAK_KEY, 0);
  s_peak_seen_g   = s_peak_stored_g;
}

float loadCellPeakG() { return s_peak_seen_g; }

void loadCellFactorChanged(float old_factor, float new_factor) {
  if (s_peak_seen_g <= 0.0f || !loadPeakVoidedByFactor(old_factor, new_factor)) return;
  logSDf("Load cell: factor %.1f -> %.1f, the highest load weighed in the old one goes",
         old_factor, new_factor);
  loadCellForgetPeak();
}

void loadCellForgetPeak() {
  prefsRemoveKey(LOAD_PEAK_KEY);
  s_peak_stored_g = 0.0f;
  s_peak_seen_g   = 0.0f;
  logSD("Load cell: highest load forgotten");
}

// Kept whether a rated load is set or not: the number is what a size is chosen
// by, and what an overload is told by later.
static void notePeak(float gross_g) {
  const uint32_t now = millis();
  if (!isfinite(gross_g)) return;
  if (gross_g > s_peak_seen_g) s_peak_seen_g = gross_g;
  const uint32_t since = s_peak_written ? now - s_peak_written_ms : UINT32_MAX;
  if (!loadPeakWorthStoring(s_peak_seen_g, s_peak_stored_g, since)) return;
  // Counted as a write either way: a failing NVS is not asked every pass.
  s_peak_written    = true;
  s_peak_written_ms = now;
  if (!prefsPutInt(LOAD_PEAK_KEY, (int)lroundf(s_peak_seen_g))) {
    // Taken as stored all the same, so a failing NVS is not asked and logged
    // again every 10 s; the next step up tries once more.
    s_peak_stored_g = s_peak_seen_g;
    logSD("Load cell: the highest load could not be stored");
    return;
  }
  s_peak_stored_g = s_peak_seen_g;
  logSDf("Load cell: highest load so far %.0f g", s_peak_seen_g);
  // The load cell row names it: an open Spools & scale is rebuilt in place,
  // as after a change in the browser (ui/settings_refresh.h). At most every
  // 10 s, and only for a new high.
  web_settings_refresh_pending = true;
}

// scale_weight_g is the load above the current zero, and every tare moves that
// zero: TARE with a spool on the pad, the automatic tare, a zero set by the
// BamBuddy server. A 2 kg cell tared under a 1.5 kg spool reads 0 g with
// 1.5 kg on its beam, and another 1 kg on top would read 1 kg - well under the
// rated load on screen, 25 % over it on the beam. So the load is counted from
// the zero the calibration took with the pad empty, which no tare touches:
// (raw - cal_zero) / factor = pad_g + (zero_offset - cal_zero) / factor.
//
// What even that zero cannot see is the pad itself and whatever is screwed to
// the beam: they were on it when it was taken. They weigh grams to a few
// hundred, a small share of any cell's rated load, and the 2 % band above the
// limits covers the drift of the zero since then. Until a calibration has run
// under this firmware the tare's zero stands in, which is today's behaviour.
float loadCellGrossG(float pad_g) {
  if (!calZeroValid() || !calibrated()) return pad_g;
  return pad_g + (float)(zero_offset - s_cal_zero) / cal_factor;
}

static void logChange(LoadCellState from, LoadCellState to, float gross_g, uint16_t kg) {
  const float pct = loadCellPercent(gross_g, kg);
  if (to == LOAD_OVER) {
    // Straight past both limits in one reading - a spool dropped onto a small
    // cell - still crossed the rated load first, and gets its line too.
    if (from == LOAD_OK) {
      logSDf("Load cell: %.0f g on the %u kg cell - past the rated load", gross_g, (unsigned)kg);
    }
    logSDf("Load cell: %.0f g on the %u kg cell, %.0f %% of its rated load - over the safe "
           "limit of %.0f %%, weights are not written", gross_g, (unsigned)kg, pct, loadOverPct(kg));
  } else if (to == LOAD_NOTICE && from == LOAD_OK) {
    logSDf("Load cell: %.0f g on the %u kg cell, %.0f %% of its rated load - at or over the "
           "rated load", gross_g, (unsigned)kg, pct);
  } else if (to == LOAD_NOTICE) {
    logSDf("Load cell: %.0f g, back under the safe overload, weights are written again",
           gross_g);
  } else {
    // One line for the whole episode, with its peak: what tells an overloaded
    // cell from a faulty one later is how far it went and that it came back.
    logSDf("Load cell: back under the rated load, peak %.0f g on the %u kg cell (%.0f %%)",
           s_peak_g, (unsigned)kg, loadCellPercent(s_peak_g, kg));
  }
}

// The peak is taken from every reading of the chip, not from the calm 0.8 s
// average the limits judge: a hand pressing on the pad for half a second is
// gone in that mean. Read from the ring tare and calibration average from
// (hardware/scale_state.h), the readings that came in since the last pass.
// An HX711 has no such readings and gives its moving average, once the
// filter is full again after a tare.
static void notePeakReadings(float pad_g) {
  static uint32_t seen_fed = 0;
  static bool     have_previous = false;
  static float    previous_g = 0.0f;
  if (!scaleHardwareFastStrand()) {
    if (scale_filter_full) notePeak(loadCellGrossG(pad_g));
    return;
  }
  const RawRing& ring = scaleSettleRing();
  const uint32_t fed = scaleSettleFed();
  const uint32_t fresh = loadPeakFreshReadings(fed, seen_fed, ring.count);
  seen_fed = fed;
  for (uint32_t back = fresh; back > 0; back--) {
    const int at = loadPeakRingIndex(ring.next, back, SCALE_SETTLE_READINGS);
    const float g = loadCellGrossG((float)(ring.raw[at] - zero_offset) / cal_factor);
    if (have_previous) notePeak(loadPeakHeldG(previous_g, g));
    previous_g    = g;
    have_previous = true;
  }
}

void loadCellNoteSample(float pad_g) {
  const bool judged = g_scale_fitted && scale_ready && calibrated();
  if (judged) notePeakReadings(pad_g);
  const uint16_t kg = judged ? loadCellKg() : 0;

  // No cell set, or nothing to judge by: OK without a word. A scale lost while
  // out of range has not been relieved, and a line saying so would mislead.
  if (kg == 0) {
    s_state  = LOAD_OK;
    s_peak_g = 0.0f;
    return;
  }
  // Every tare, the automatic one and a zero set by BamBuddy empty the filter,
  // and its first readings are a partial average. The state stands until it
  // is full again: dropping to OK there would take the banner away for a
  // second and log the same crossing once more after every tare under load.
  if (!scale_filter_full) return;

  s_gross_g = loadCellGrossG(pad_g);

  const LoadCellState next = loadCellState(s_gross_g, kg, s_state);
  if (next != LOAD_OK && s_gross_g > s_peak_g) s_peak_g = s_gross_g;
  if (next != s_state) logChange(s_state, next, s_gross_g, kg);
  if (next == LOAD_OK) s_peak_g = 0.0f;
  s_state = next;
}

LoadCellState loadCellCurrent() { return s_state; }

// The load to judge a value by: its own reading where it has one, otherwise
// the last one the loop saw.
static float judgedGrossG(float pad_g) {
  return (pad_g >= 0.0f && calibrated()) ? loadCellGrossG(pad_g) : s_gross_g;
}

bool loadCellOutOfRange(float pad_g) {
  const uint16_t kg = loadCellKg();
  if (kg == 0) return false;
  // The value's own reading, without hysteresis: a weight taken while the cell
  // was out of range stays out of range, even once the spool is off again and
  // the live state has gone back to OK - an AMS report sent on removal, or the
  // weight popup that keeps the reading it opened with, are exactly that case.
  const bool own = pad_g >= 0.0f && calibrated();
  const LoadCellState value = own ? loadCellState(judgedGrossG(pad_g), kg, LOAD_OK) : LOAD_OK;
  return !mayWriteWeight(s_state) || !mayWriteWeight(value);
}

bool loadCellMayWrite(float pad_g, const char *what) {
  if (!loadCellOutOfRange(pad_g)) return true;
  const uint16_t kg = loadCellKg();
  const float gross_g = judgedGrossG(pad_g);
  logSDf("Load cell: %s not written - %.0f g on the %u kg cell is out of range (%.0f %%)",
         what, gross_g, (unsigned)kg, loadCellPercent(gross_g, kg));
  s_refused = true;
  return false;
}

bool loadCellCalZeroKnown() { return calZeroValid(); }

bool loadCellTakeRefusal() {
  const bool r = s_refused;
  s_refused = false;
  return r;
}
