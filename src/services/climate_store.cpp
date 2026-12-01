#include "climate_store.h"

#include <Arduino.h>
#include <esp_attr.h>
#include <esp_rom_crc.h>
#include <time.h>

#include "hardware/sd_logger.h"
#include "services/climate_days.h"
#include "services/time_service.h"

// ============================================================
//  THE HISTORY IN RTC MEMORY
//  RTC_NOINIT memory is not cleared by a restart, an update, a crash or the
//  deep sleep the standby uses; only a power cut leaves it random, which the
//  magic and the CRC catch. Its times are millis() of the boot that wrote
//  them, so a wall clock anchor goes with them: after the next boot, once NTP
//  has set the clock, the history is moved by the time the scale was away
//  (climateHistoryShift). Until then the readings only feed the smoothing.
// ============================================================

// Bumped with any change to ClimateRtc or ClimateHistory, so a firmware update
// never reads the old layout as the new one.
#define CLIMATE_RTC_MAGIC        0x434C4D02UL   // "CLM", layout 2
// Without a clock this long after boot, the kept history cannot be placed and
// is dropped; the scale then starts a new one.
#define CLIMATE_RESTORE_WAIT_MS  (5UL * 60UL * 1000UL)
#define CLIMATE_MS_PER_S         1000UL
// Away longer than the history reaches back, nothing of it would show.
#define CLIMATE_KEEP_MAX_S       (24L * 60L * 60L)

struct ClimateRtc {
  uint32_t magic;
  ClimateHistory hist;
  uint32_t anchor_ms;     // millis() at the last write
  int64_t anchor_epoch;   // wall clock then, 0 while it was not set
  uint32_t crc;           // over everything above
};

RTC_NOINIT_ATTR static ClimateRtc s_rtc;

static ClimateSmooth s_smooth = { false, 0, 0 };
// A history from before this boot waits here for the clock.
static bool s_restore_pending = false;
static bool s_begun = false;

static uint32_t rtcCrc() {
  return esp_rom_crc32_le(0, (const uint8_t *)&s_rtc, offsetof(ClimateRtc, crc));
}

static void seal(uint32_t now_ms) {
  if (timeClockSet()) {
    s_rtc.anchor_ms = now_ms;
    s_rtc.anchor_epoch = (int64_t)time(nullptr);
  }
  s_rtc.magic = CLIMATE_RTC_MAGIC;
  s_rtc.crc = rtcCrc();
}

static void startFresh(const char *why) {
  climateHistoryReset(&s_rtc.hist);
  s_rtc.anchor_ms = 0;
  s_rtc.anchor_epoch = 0;
  seal(millis());
  s_restore_pending = false;
  logSDf("Climate: history starts fresh (%s)", why);
}

void climateStoreBegin() {
  if (s_begun) return;
  s_begun = true;
  if (s_rtc.magic != CLIMATE_RTC_MAGIC || s_rtc.crc != rtcCrc()) {
    startFresh("nothing kept");
    return;
  }
  if (s_rtc.anchor_epoch == 0) {
    startFresh("kept history has no clock time");
    return;
  }
  s_restore_pending = true;
  logSDf("Climate: %u slots kept, placing them once the clock is set",
         (unsigned)climateHistorySize(&s_rtc.hist));
}

// Moves the kept history to this boot's millis() once the clock allows it.
static void tryRestore(uint32_t now_ms) {
  if (!timeClockSet()) {
    if (now_ms >= CLIMATE_RESTORE_WAIT_MS) startFresh("no clock time to place the kept history");
    return;
  }
  const int64_t now_epoch = (int64_t)time(nullptr);
  if (now_epoch < s_rtc.anchor_epoch) {
    startFresh("clock went back");
    return;
  }
  if (now_epoch - s_rtc.anchor_epoch > CLIMATE_KEEP_MAX_S) {
    startFresh("away longer than the history reaches back");
    return;
  }
  const uint32_t away_ms = (uint32_t)(now_epoch - s_rtc.anchor_epoch) * CLIMATE_MS_PER_S;
  climateHistoryShift(&s_rtc.hist, s_rtc.anchor_ms, now_ms, away_ms);
  s_restore_pending = false;
  seal(now_ms);
  logSDf("Climate: kept history placed, scale was away %lu s",
         (unsigned long)(away_ms / CLIMATE_MS_PER_S));
}

void climateStoreAdd(float temp_c, float rh_pct, uint32_t now_ms) {
  climateStoreBegin();
  climateSmoothAdd(&s_smooth, temp_c, rh_pct);
  climateDaysAdd(temp_c, rh_pct);
  if (s_restore_pending) tryRestore(now_ms);
  if (s_restore_pending) return;
  climateHistoryAdd(&s_rtc.hist, temp_c, rh_pct, now_ms);
  seal(now_ms);
}

void climateStoreRestartSmoothing() {
  climateSmoothReset(&s_smooth);
}

bool climateStoreSmoothed(float *temp_c, float *rh_pct) {
  if (!s_smooth.ready) return false;
  *temp_c = s_smooth.temp_c;
  *rh_pct = s_smooth.rh_pct;
  return true;
}

const ClimateHistory &climateStoreHistory() {
  // A history still waiting for the clock is not drawn: its times belong to
  // the last boot. An empty one stands in.
  static const ClimateHistory s_empty = {};
  climateStoreBegin();
  return s_restore_pending ? s_empty : s_rtc.hist;
}
