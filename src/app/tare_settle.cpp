// Waits for a steady pad on behalf of tare and calibration, see tare_settle.h.
#include "app/tare_settle.h"

#include <Arduino.h>

#include "app/app_state.h"
#include "hardware/scale.h"
#include "hardware/scale_settle.h"
#include "hardware/scale_state.h"
#include "hardware/sd_logger.h"

static TareSettleDone s_done = nullptr;
static const char *s_source = "";
static bool s_with_load = false;
static uint32_t s_since_ms = 0;
static uint32_t s_fed_at_start = 0;

static int32_t limitNow() {
  const int32_t base = scaleHardwareSettleLimit();
  if (!s_with_load) return base;
  return settleLimitCounts(base, rawRingMean(scaleSettleRing()) - zero_offset);
}

// Cleared before the answer, so the answer may ask again.
static void finish(int32_t raw, TareSettleEnd how) {
  TareSettleDone done = s_done;
  s_done = nullptr;
  done(raw, how);
}

static void logTaken(const char *what, int32_t limit) {
  const RawRing &ring = scaleSettleRing();
  logSDf("Tare: %s %s after %lu ms, mean of %d readings (spread %d, limit %d)", s_source, what,
         (unsigned long)(millis() - s_since_ms), SCALE_SETTLE_READINGS, (int)rawRingSpread(ring),
         (int)limit);
}

void tareSettleRequest(TareSettleDone done, const char *source, bool with_load) {
  // A different one waiting hears that it will get no value: the server's
  // tare must still be answered, a calibration step must drop its notice.
  if (s_done && s_done != done) {
    logSDf("Tare: %s replaced by %s", s_source, source);
    finish(0, TARE_SETTLE_REPLACED);
  }
  s_done = done;
  s_source = source;
  s_with_load = with_load;
  s_since_ms = millis();
  s_fed_at_start = scaleSettleFed();
  if (!scaleHardwareSettles()) {
    // An HX711: one reading, as before the wait was built.
    finish(scaleHardwareReadRaw(), TARE_SETTLE_STILL);
    return;
  }
  // Already steady before the tap: no wait at all, as quick as the single
  // reading it replaces. Only a pad still moving makes the user wait.
  const int32_t limit = limitNow();
  if (rawRingStill(scaleSettleRing(), limit, millis(), scaleHardwareSettleMaxAgeMs())) {
    logTaken("steady", limit);
    finish(rawRingMean(scaleSettleRing()), TARE_SETTLE_STILL);
    return;
  }
  logSDf("Tare: %s waits for a steady pad", source);
}

void tareSettleTick() {
  if (!s_done) return;
  // Checked again before anything is stored: the scale may have left the
  // bus while the user waited, and a lost NAU7802 reads all ones.
  if (!scale_ready || !scaleHardwarePresent()) {
    logSDf("Tare: %s cancelled, the scale stopped answering", s_source);
    finish(0, TARE_SETTLE_LOST);
    return;
  }
  const int32_t limit = limitNow();
  const bool still = rawRingStill(scaleSettleRing(), limit, millis(), scaleHardwareSettleMaxAgeMs());
  const int fresh = (int)(scaleSettleFed() - s_fed_at_start);
  const SettleVerdict v = settleVerdict(still, fresh, millis() - s_since_ms);
  if (v == SETTLE_WAIT) return;
  const bool steady = (v == SETTLE_STILL);
  logTaken(steady ? "steady" : "NOT steady, taken anyway", limit);
  finish(rawRingMean(scaleSettleRing()), steady ? TARE_SETTLE_STILL : TARE_SETTLE_UNSETTLED);
}
