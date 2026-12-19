#pragma once
// Tare and calibration wait for a steady pad and take the mean of the last
// raw readings, instead of the single reading they took before (plan
// "Gewicht und Regeln", section 5). Pure logic: no hardware, no clock.
#include <stdint.h>

// The readings a zero or a factor is averaged from: about 0.9 s on a NAU7802
// (9.2 conversions/s), 0.8 s on an RS485 cell (one every 100 ms).
constexpr int SCALE_SETTLE_READINGS = 8;
// A reading older than this no longer says how the pad lies now: the loop
// can stall for 1.9 s while a Bambu tag is read, with no reading at all. A
// chip read more slowly gets more (scaleHardwareSettleMaxAgeMs()).
constexpr uint32_t SCALE_SETTLE_MAX_AGE_MS = 1500;
// The longest wait after the tap. Past it the mean of the last readings is
// taken anyway, with a log line and a hint: tare and calibration never fail
// for want of stillness (Nikolai, 16.12.2026).
constexpr uint32_t SCALE_SETTLE_MAX_WAIT_MS = 3000;
// With a load, the limit also grows with it: 0.05 % of the load, so 0.5 g at
// 1000 g whatever the factor.
constexpr int32_t SCALE_SETTLE_LOAD_DIVISOR = 2000;

struct RawRing {
  int32_t  raw[SCALE_SETTLE_READINGS];
  uint32_t at_ms[SCALE_SETTLE_READINGS];
  int count;
  int next;
};

enum SettleVerdict {
  SETTLE_WAIT,        // not steady yet, time left
  SETTLE_STILL,       // steady: take the mean
  SETTLE_UNSETTLED,   // the wait is over: take the mean, say it was not steady
};

void rawRingReset(RawRing &r);
void rawRingAdd(RawRing &r, int32_t raw, uint32_t now_ms);
// All SCALE_SETTLE_READINGS readings are younger than max_age_ms and span at
// most limit_counts.
bool rawRingStill(const RawRing &r, int32_t limit_counts, uint32_t now_ms, uint32_t max_age_ms);
// Highest minus lowest of the readings held, for the log.
int32_t rawRingSpread(const RawRing &r);
// The mean of the readings held, 0 with none.
int32_t rawRingMean(const RawRing &r);
// The limit for a reading load_counts away from the zero: the chip's own
// limit, or 0.05 % of the load where that is larger.
int32_t settleLimitCounts(int32_t base_counts, int32_t load_counts);
// fresh: readings that arrived since the tap. The wait ends on time only
// once a full set of them came in, so a stalled loop waits for readings,
// not for the clock.
SettleVerdict settleVerdict(bool still, int fresh, uint32_t waited_ms);
