// Stillness and mean for tare and calibration, see scale_settle.h.
#include "hardware/scale_settle.h"

#include <stdlib.h>

void rawRingReset(RawRing &r) {
  r = RawRing{};
}

void rawRingAdd(RawRing &r, int32_t raw, uint32_t now_ms) {
  r.raw[r.next] = raw;
  r.at_ms[r.next] = now_ms;
  r.next = (r.next + 1) % SCALE_SETTLE_READINGS;
  if (r.count < SCALE_SETTLE_READINGS) r.count++;
}

bool rawRingStill(const RawRing &r, int32_t limit_counts, uint32_t now_ms, uint32_t max_age_ms) {
  if (r.count < SCALE_SETTLE_READINGS) return false;
  int32_t lo = r.raw[0], hi = r.raw[0];
  for (int i = 0; i < SCALE_SETTLE_READINGS; i++) {
    if (now_ms - r.at_ms[i] > max_age_ms) return false;
    if (r.raw[i] < lo) lo = r.raw[i];
    if (r.raw[i] > hi) hi = r.raw[i];
  }
  return hi - lo <= limit_counts;
}

int32_t rawRingSpread(const RawRing &r) {
  if (r.count == 0) return 0;
  int32_t lo = r.raw[0], hi = r.raw[0];
  for (int i = 1; i < r.count; i++) {
    if (r.raw[i] < lo) lo = r.raw[i];
    if (r.raw[i] > hi) hi = r.raw[i];
  }
  return hi - lo;
}

int32_t rawRingMean(const RawRing &r) {
  if (r.count == 0) return 0;
  int64_t sum = 0;
  for (int i = 0; i < r.count; i++) sum += r.raw[i];
  // Rounded, not truncated: a truncated mean leans towards zero by up to a
  // count, on every tare.
  const int64_t half = (sum >= 0 ? r.count : -r.count) / 2;
  return (int32_t)((sum + half) / r.count);
}

int32_t settleLimitCounts(int32_t base_counts, int32_t load_counts) {
  const int32_t by_load = abs(load_counts) / SCALE_SETTLE_LOAD_DIVISOR;
  return by_load > base_counts ? by_load : base_counts;
}

SettleVerdict settleVerdict(bool still, int fresh, uint32_t waited_ms) {
  if (still) return SETTLE_STILL;
  if (waited_ms >= SCALE_SETTLE_MAX_WAIT_MS && fresh >= SCALE_SETTLE_READINGS) return SETTLE_UNSETTLED;
  return SETTLE_WAIT;
}
