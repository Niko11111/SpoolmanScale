"""Compile the production climate rules and read the decisions back: the
running average starts at the first reading and settles, the history keeps
ten minute means, leaves a gap empty, wraps after 24 hours and survives a
millis() overflow (services/climate_rules.h)."""
import subprocess
import tempfile
from pathlib import Path

root = Path(__file__).parents[1]
source = r"""
#include "services/climate_rules.h"
#include <cassert>
#include <cmath>
#include <string>

static bool near(float a, float b) { return std::fabs(a - b) < 0.011f; }
static const uint32_t MIN_MS = 60UL * 1000UL;

int main() {
  // Smoothing: the first reading as it is, then 20 % of every step.
  ClimateSmooth s;
  climateSmoothReset(&s);
  climateSmoothAdd(&s, 20.0f, 50.0f);
  assert(s.ready && near(s.temp_c, 20.0f) && near(s.rh_pct, 50.0f));
  climateSmoothAdd(&s, 25.0f, 60.0f);
  assert(near(s.temp_c, 21.0f) && near(s.rh_pct, 52.0f));
  // A step settles to within 1 % in about 20 readings, i.e. 20 minutes.
  for (int i = 0; i < 20; i++) climateSmoothAdd(&s, 25.0f, 60.0f);
  assert(std::fabs(s.rh_pct - 60.0f) < 0.2f);

  static ClimateHistory h;
  climateHistoryReset(&h);
  assert(climateHistorySize(&h) == 0);
  float t = 0, rh = 0;
  assert(!climateHistoryAt(&h, 0, &t, &rh));

  // Ten readings, one a minute, in the first slot: the open slot is their mean.
  const uint32_t t0 = 5000;
  for (int i = 0; i < 10; i++) climateHistoryAdd(&h, 20.0f + i * 0.1f, 50.0f + i, t0 + i * MIN_MS);
  assert(climateHistorySize(&h) == 1);
  assert(climateHistoryAt(&h, 0, &t, &rh));
  assert(near(t, 20.45f) && near(rh, 54.5f));

  // The open slot also keeps each reading with its time.
  assert(h.recent_n == 10);
  uint32_t at = 0;
  assert(climateHistoryRecentAt(&h, 3, &t, &rh, &at) && near(t, 20.3f) && near(rh, 53.0f));
  assert(at == t0 + 3 * MIN_MS);
  assert(!climateHistoryRecentAt(&h, 10, &t, &rh, &at));

  // The eleventh minute closes it and opens the next.
  climateHistoryAdd(&h, 22.0f, 40.0f, t0 + 10 * MIN_MS);
  assert(h.count == 1 && climateHistorySize(&h) == 2);
  assert(climateHistoryAt(&h, 0, &t, &rh) && near(t, 20.45f) && near(rh, 54.5f));
  assert(climateHistoryAt(&h, 1, &t, &rh) && near(t, 22.0f) && near(rh, 40.0f));
  // Closing a slot starts the single readings over with the new one.
  assert(h.recent_n == 1);
  assert(climateHistoryRecentAt(&h, 0, &t, &rh, &at) && near(t, 22.0f) && at == t0 + 10 * MIN_MS);

  // A sensor away for 35 minutes: slot 2 closed, then three empty slots, and
  // the reading lands in the slot its time belongs to.
  climateHistoryAdd(&h, 23.0f, 45.0f, t0 + 45 * MIN_MS);
  assert(h.count == 4 && climateHistorySize(&h) == 5);
  assert(climateHistoryAt(&h, 1, &t, &rh) && near(t, 22.0f));
  assert(!climateHistoryAt(&h, 2, &t, &rh));
  assert(!climateHistoryAt(&h, 3, &t, &rh));
  assert(climateHistoryAt(&h, 4, &t, &rh) && near(t, 23.0f) && near(rh, 45.0f));

  // Two days on: the ring holds 24 h, all of it empty but the newest reading.
  climateHistoryAdd(&h, 18.0f, 60.0f, t0 + 45 * MIN_MS + 2UL * 24UL * 60UL * MIN_MS);
  assert(h.count == CLIMATE_SLOTS);
  assert(climateHistorySize(&h) == CLIMATE_SLOTS + 1);
  for (uint16_t i = 0; i < CLIMATE_SLOTS - 1; i++) assert(!climateHistoryAt(&h, i, &t, &rh));
  assert(climateHistoryAt(&h, CLIMATE_SLOTS, &t, &rh) && near(t, 18.0f) && near(rh, 60.0f));
  assert(!climateHistoryAt(&h, CLIMATE_SLOTS + 1, &t, &rh));

  // A day of readings fills every slot and the oldest falls out.
  climateHistoryReset(&h);
  for (uint32_t m = 0; m < 25UL * 60UL; m++) {
    climateHistoryAdd(&h, (float)(m / 60), 50.0f, m * MIN_MS);
  }
  assert(h.count == CLIMATE_SLOTS);
  // 149 slots closed, the ring keeps the last 144: the oldest is minutes
  // 50..59 (hour 0), the newest closed one minutes 1480..1489 (hour 24).
  assert(climateHistoryAt(&h, 0, &t, &rh) && near(t, 0.0f));
  assert(climateHistoryAt(&h, CLIMATE_SLOTS - 1, &t, &rh) && near(t, 24.0f));

  // Across the millis() overflow at about 49.7 days.
  climateHistoryReset(&h);
  const uint32_t before = 0xFFFFFFFFu - 2 * MIN_MS;
  climateHistoryAdd(&h, 20.0f, 50.0f, before);
  climateHistoryAdd(&h, 21.0f, 50.0f, before + 11 * MIN_MS);   // wraps
  assert(h.count == 1 && climateHistorySize(&h) == 2);
  assert(climateHistoryAt(&h, 1, &t, &rh) && near(t, 21.0f));

  // Points for drawing: closed slots at their middle, then the open slot's
  // readings at their own age. 25 minutes after the start, 5 minutes into slot 3.
  climateHistoryReset(&h);
  for (uint32_t m = 0; m <= 25; m++) climateHistoryAdd(&h, 20.0f, 50.0f + m, m * MIN_MS);
  assert(h.count == 2 && h.recent_n == 6);
  assert(climatePointCount(&h) == 8);
  const uint32_t now = 25 * MIN_MS + 30000;   // half a minute after the last reading
  ClimatePoint p = climatePointAt(&h, 0, now);
  assert(p.ok && near(p.age_min, 5.5f + 10 + 5) && near(p.rh_pct, 54.5f));
  p = climatePointAt(&h, 1, now);
  assert(p.ok && near(p.age_min, 5.5f + 5));
  p = climatePointAt(&h, 7, now);
  assert(p.ok && near(p.age_min, 0.5f) && near(p.rh_pct, 75.0f));

  // The axis grows in steps and stops at a day.
  assert(climateAxisSpanMin(0) == 60);
  assert(climateAxisSpanMin(23) == 60);
  assert(climateAxisSpanMin(61) == 180);
  assert(climateAxisSpanMin(700) == 720);
  assert(climateAxisSpanMin(1435) == 1440);
  assert(climateAxisSpanMin(5000) == 1440);

  // A flat room still gets an axis of min_span, a lively one its own range,
  // both with 8 % air.
  ClimateRange r = climateChartRange(52.0f, 52.0f, 10.0f);
  assert(near(r.lo, 47.0f - 0.8f) && near(r.hi, 57.0f + 0.8f));
  r = climateChartRange(40.0f, 60.0f, 10.0f);
  assert(near(r.lo, 38.4f) && near(r.hi, 61.6f));

  // Fahrenheit: the fixed points and a room, and a span without the offset.
  assert(near(climateCtoF(0.0f), 32.0f));
  assert(near(climateCtoF(100.0f), 212.0f));
  assert(near(climateCtoF(21.4f), 70.52f));
  assert(near(climateCtoF(-40.0f), -40.0f));
  assert(near(climateSpanCtoF(2.0f), 3.6f));

  // Time marks fall on round times for every span, and read as hours or minutes.
  const uint16_t spans[] = { 60, 180, 360, 720, 1440 };
  for (uint16_t sp : spans) {
    const uint8_t d = climateAxisDivisions(sp);
    assert(sp % d == 0);
    for (uint8_t k = 0; k < d; k++) {
      const uint16_t ago = climateAxisMarkAgo(sp, k);
      assert(sp < 180 || ago % 60 == 0);
    }
  }
  assert(climateAxisMarkAgo(180, 1) == 120 && climateAxisMarkAgo(360, 2) == 120);
  assert(climateAxisMarkAgo(1440, 3) == 360 && climateAxisMarkAgo(60, 1) == 45);
  char lbl[16];
  climateAgoLabel(lbl, sizeof(lbl), 360);
  assert(std::string(lbl) == "-6 h");
  climateAgoLabel(lbl, sizeof(lbl), 45);
  assert(std::string(lbl) == "-45 min");

  // The humidity axis stays inside 0..100 %.
  ClimateRange c = climateClampRange(climateChartRange(2.0f, 3.0f, 10.0f), 0.0f, 100.0f);
  assert(c.lo == 0.0f && c.hi > 3.0f);
  c = climateClampRange(climateChartRange(97.0f, 99.0f, 10.0f), 0.0f, 100.0f);
  assert(c.hi == 100.0f && c.lo < 97.0f);

  // A gap inside the points: the slot reports no reading, the line breaks.
  climateHistoryReset(&h);
  climateHistoryAdd(&h, 20.0f, 50.0f, 0);
  climateHistoryAdd(&h, 21.0f, 51.0f, 25 * MIN_MS);   // slot 1 empty
  assert(h.count == 2);
  p = climatePointAt(&h, 1, 25 * MIN_MS);
  assert(!p.ok);

  // More readings in one slot than are kept singly: the mean counts them all.
  climateHistoryReset(&h);
  for (int i = 0; i < 20; i++) climateHistoryAdd(&h, 20.0f, (float)i, i * 1000);
  assert(h.recent_n == CLIMATE_RECENT_MAX && h.n == 20);
  assert(climateHistoryAt(&h, 0, &t, &rh) && near(rh, 9.5f));

  // Point ages across the millis() overflow.
  climateHistoryReset(&h);
  const uint32_t wrap0 = 0xFFFFFFFFu - 30000;
  climateHistoryAdd(&h, 20.0f, 50.0f, wrap0);
  p = climatePointAt(&h, 0, wrap0 + 2 * MIN_MS);
  assert(p.ok && near(p.age_min, 2.0f));

  // Across a restart: 25 minutes of readings, the scale away for 2 hours,
  // the new boot at millis() 7000. Every point keeps its age plus 2 hours.
  climateHistoryReset(&h);
  for (uint32_t m = 0; m <= 25; m++) climateHistoryAdd(&h, 20.0f, 50.0f + m, 100000 + m * MIN_MS);
  const uint32_t old_now = 100000 + 25 * MIN_MS + 30000;
  const ClimatePoint before_last = climatePointAt(&h, 7, old_now);
  const ClimatePoint before_first = climatePointAt(&h, 0, old_now);
  climateHistoryShift(&h, old_now, 7000, 120 * MIN_MS);
  const ClimatePoint after_last = climatePointAt(&h, 7, 7000);
  const ClimatePoint after_first = climatePointAt(&h, 0, 7000);
  assert(near(after_last.age_min, before_last.age_min + 120));
  assert(near(after_first.age_min, before_first.age_min + 120));
  // The next reading closes the open slot and fills the 2 hours as empty.
  climateHistoryAdd(&h, 21.0f, 60.0f, 7000);
  assert(h.count == 2 + 1 + 11 && h.recent_n == 1);
  assert(climateHistoryAt(&h, 2, &t, &rh) && near(rh, 72.5f));   // minutes 20..25
  assert(!climateHistoryAt(&h, 3, &t, &rh));

  // Below zero rounds the right way.
  climateHistoryReset(&h);
  climateHistoryAdd(&h, -5.555f, 50.0f, 0);
  assert(climateHistoryAt(&h, 0, &t, &rh) && near(t, -5.56f));
  return 0;
}
"""

with tempfile.TemporaryDirectory() as tmp:
    cpp = Path(tmp) / "test.cpp"
    binary = Path(tmp) / "test"
    cpp.write_text(source, encoding="utf-8")
    subprocess.run(["c++", "-std=c++17", "-Wall", "-Wextra", "-Werror", "-I", str(root / "src"),
                    str(cpp), "-o", str(binary)], check=True)
    subprocess.run([str(binary)], check=True)
print("climate rules ok")
