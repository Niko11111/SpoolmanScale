"""Compile the stillness check for tare and calibration
(hardware/scale_settle.cpp) and run it on NAU7802 readings recorded on
Gen 1 (19.12.2026, factor 1199.25): an empty pad is still, a spool landing is
not until it lies, old readings never count, the wait ends on time only with
fresh readings, and the mean is rounded."""
import subprocess
import tempfile
from pathlib import Path

root = Path(__file__).parents[1]
source = r"""
#include "hardware/scale_settle.h"
#include <cassert>

static const int32_t NAU_LIMIT = 400;   // the chip's own limit in scale.cpp
static const uint32_t AGE = SCALE_SETTLE_MAX_AGE_MS;

int main() {
  RawRing r;
  rawRingReset(r);
  assert(!rawRingStill(r, NAU_LIMIT, 0, AGE));
  assert(rawRingMean(r) == 0);

  // Empty pad, eight conversions about 110 ms apart: still, mean in the middle.
  const int32_t empty[] = {171259, 171152, 171209, 171192, 171193, 171332, 171285, 171188};
  uint32_t t = 1000;
  for (int i = 0; i < 7; i++) { rawRingAdd(r, empty[i], t); t += 110; }
  assert(!rawRingStill(r, NAU_LIMIT, t, AGE));        // seven are not enough
  rawRingAdd(r, empty[7], t);
  assert(rawRingStill(r, NAU_LIMIT, t, AGE));
  assert(rawRingMean(r) == 171226);              // 1369810 / 8 = 171226.25

  // The same readings, but the loop stalled 1.9 s for a Bambu tag: too old.
  assert(!rawRingStill(r, NAU_LIMIT, t + 1900, AGE));

  // A spool lands (rec 25.9 s): not still while it comes down ...
  const int32_t landing[] = {326652, 558721, 938522, 1322159, 1579986, 1655381, 1659590, 1659603};
  for (int32_t v : landing) { t += 110; rawRingAdd(r, v, t); }
  const int32_t load = 1659603 - 171393;
  const int32_t lim = settleLimitCounts(NAU_LIMIT, load);
  assert(lim == 744);                            // 0.05 % of the load beats 400
  assert(!rawRingStill(r, lim, t, AGE));
  // ... and still once it lies.
  const int32_t lying[] = {1659616, 1659665, 1659694, 1659809, 1659812, 1659739, 1659628, 1659615};
  for (int32_t v : lying) { t += 110; rawRingAdd(r, v, t); }
  assert(rawRingStill(r, lim, t, AGE));
  assert(rawRingMean(r) == 1659697);             // 13277578 / 8 = 1659697.25

  // Small loads keep the chip's limit.
  assert(settleLimitCounts(NAU_LIMIT, 12000) == NAU_LIMIT);
  assert(settleLimitCounts(NAU_LIMIT, -2000000) == 1000);

  // Negative raws round away from zero like positive ones.
  RawRing n;
  rawRingReset(n);
  for (int i = 0; i < 7; i++) rawRingAdd(n, -10, 0);
  rawRingAdd(n, -13, 0);
  assert(rawRingMean(n) == -10);                 // -83 / 8 = -10.375

  // millis() wraps between the readings and the check: still counts.
  RawRing w;
  rawRingReset(w);
  uint32_t tw = 0xFFFFFF00u;
  for (int i = 0; i < 8; i++) { rawRingAdd(w, 1000, tw); tw += 100; }
  assert(tw < 0x1000u);
  assert(rawRingStill(w, NAU_LIMIT, tw, AGE));

  // One reading older than the age among seven young ones: not still.
  RawRing o;
  rawRingReset(o);
  rawRingAdd(o, 1000, 0);
  for (int i = 0; i < 7; i++) rawRingAdd(o, 1000, 1400 + i * 10);
  assert(!rawRingStill(o, NAU_LIMIT, 1501, AGE));
  // A slowed RS485 cell (1000 ms pace) passes a longer age: still.
  assert(rawRingStill(o, NAU_LIMIT, 1501, 12000));

  // Spread exactly at the limit is still, one count over is not.
  RawRing e;
  rawRingReset(e);
  for (int i = 0; i < 7; i++) rawRingAdd(e, 0, 0);
  rawRingAdd(e, NAU_LIMIT, 0);
  assert(rawRingSpread(e) == NAU_LIMIT);
  assert(rawRingStill(e, NAU_LIMIT, 0, AGE));
  rawRingAdd(e, NAU_LIMIT + 1, 0);
  assert(!rawRingStill(e, NAU_LIMIT, 0, AGE));
  assert(settleLimitCounts(NAU_LIMIT, 800000) == NAU_LIMIT);   // 400 either way
  assert(settleLimitCounts(NAU_LIMIT, 802000) == 401);

  // Exact halves round away from zero on both signs, and fewer than eight
  // readings average over what is there.
  RawRing h;
  rawRingReset(h);
  for (int i = 0; i < 4; i++) rawRingAdd(h, 1, 0);
  for (int i = 0; i < 4; i++) rawRingAdd(h, 0, 0);
  assert(rawRingMean(h) == 1);                   // 4 / 8 = 0.5
  RawRing hn;
  rawRingReset(hn);
  for (int i = 0; i < 4; i++) rawRingAdd(hn, -1, 0);
  for (int i = 0; i < 4; i++) rawRingAdd(hn, 0, 0);
  assert(rawRingMean(hn) == -1);                 // -4 / 8 = -0.5
  RawRing few;
  rawRingReset(few);
  rawRingAdd(few, 10, 0);
  rawRingAdd(few, 20, 0);
  assert(rawRingMean(few) == 15);
  assert(rawRingSpread(few) == 10);

  // An RS485 cell in milligrams, 100 mg steps while a spool lies: still
  // under its 300 mg limit, and the mean in between.
  RawRing mg;
  rawRingReset(mg);
  const int32_t cell[] = {1241100, 1241200, 1241100, 1241100, 1241200, 1241100, 1241200, 1241100};
  for (int i = 0; i < 8; i++) rawRingAdd(mg, cell[i], i * 100);
  assert(rawRingStill(mg, settleLimitCounts(300, 1241100), 800, AGE));
  assert(rawRingMean(mg) == 1241138);            // 9929000 / 8 = 1241137.5

  // The verdict: still wins at once; the wait ends after 3 s, but only with
  // a full set of fresh readings.
  assert(settleVerdict(true, 0, 0) == SETTLE_STILL);
  assert(settleVerdict(false, 8, 2999) == SETTLE_WAIT);
  assert(settleVerdict(false, 7, 5000) == SETTLE_WAIT);
  assert(settleVerdict(false, 8, 3000) == SETTLE_UNSETTLED);
  return 0;
}
"""

with tempfile.TemporaryDirectory() as tmp:
    cpp = Path(tmp) / "t.cpp"
    binary = Path(tmp) / "t"
    cpp.write_text(source, encoding="utf-8")
    subprocess.run(["c++", "-std=c++17", f"-I{root / 'src'}", str(cpp),
                    str(root / "src" / "hardware" / "scale_settle.cpp"), "-o", str(binary)], check=True)
    subprocess.run([str(binary)], check=True)
print("scale settle: ok")
