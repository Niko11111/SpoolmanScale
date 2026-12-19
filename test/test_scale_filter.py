"""Compile the fast weight strand (hardware/scale_filter.cpp) and check how
it follows a spool put down, ignores a single spike, stays still while the
pad does, and when it calls the pad settled."""
import subprocess
import tempfile
from pathlib import Path

root = Path(__file__).parents[1]
source = r"""
#include "hardware/scale_filter.h"
#include <cassert>
#include <cmath>

static bool near(float a, float b, float tol = 0.01f) { return fabsf(a - b) <= tol; }

int main() {
  ScaleFastStrand s;
  scaleFastReset(s);
  assert(!scaleFastHasValue(s));
  assert(!scaleFastSettled(s));

  // Empty pad with NAU7802-sized noise: the mean stays within it.
  const float noise[] = {0.05f, -0.04f, 0.1f, -0.08f, 0.02f, 0.0f, -0.1f, 0.07f};
  for (float n : noise) scaleFastAdd(s, n);
  assert(scaleFastHasValue(s));
  assert(fabsf(scaleFastMean(s)) < 0.05f);
  assert(scaleFastSettled(s));

  // A spool lands (rec_09, 19.12.2026): 38.6, 127.7, 303.0, then 361.4.
  // The mean moves only on the second far reading, and starts at it.
  assert(near(scaleFastAdd(s, 38.6f), scaleFastMean(s)));
  assert(fabsf(scaleFastMean(s)) < 0.05f);          // first far reading held
  assert(near(scaleFastAdd(s, 127.7f), 127.7f));    // confirmed: a jump
  assert(!scaleFastSettled(s));
  assert(near(scaleFastAdd(s, 303.0f), 127.7f));    // far again, held
  assert(near(scaleFastAdd(s, 361.4f), 361.4f));    // confirmed: at the final value
  for (int i = 0; i < 4; i++) scaleFastAdd(s, 361.4f);
  assert(scaleFastSettled(s));
  assert(near(scaleFastMean(s), 361.4f));

  // One spike (a knock) does not move the display.
  assert(near(scaleFastAdd(s, 380.0f), 361.4f));
  assert(near(scaleFastAdd(s, 361.4f), 361.4f));
  // ... but it was a real reading, so the pad is not settled right after it.
  assert(!scaleFastSettled(s));
  for (int i = 0; i < 5; i++) scaleFastAdd(s, 361.4f);
  assert(scaleFastSettled(s));

  // Lying still, the mean takes at most SCALE_FAST_MAX_READINGS readings:
  // a slow change of 0.1 g per reading shows up within that window.
  ScaleFastStrand c;
  scaleFastReset(c);
  for (int i = 0; i < SCALE_FAST_MAX_READINGS; i++) scaleFastAdd(c, 100.0f);
  for (int i = 0; i < SCALE_FAST_MAX_READINGS; i++) scaleFastAdd(c, 101.0f);
  assert(near(scaleFastMean(c), 101.0f));

  // Small steps under the jump threshold are averaged, not jumped.
  ScaleFastStrand d;
  scaleFastReset(d);
  scaleFastAdd(d, 10.0f);
  scaleFastAdd(d, 12.0f);
  assert(near(scaleFastMean(d), 11.0f));
  assert(!scaleFastSettled(d));   // only two readings so far

  // The brake: lying still, the mean wanders between two tenths and the
  // value shown stays; a real shift of 0.1 g moves it; a lift drops at once.
  ScaleFastStrand b;
  scaleFastReset(b);
  for (int i = 0; i < 16; i++) scaleFastAdd(b, 361.44f);
  const float held = scaleFastShown(b);
  const float wobble[] = {361.47f, 361.43f, 361.48f, 361.46f, 361.42f, 361.49f, 361.45f, 361.47f};
  for (float w : wobble) scaleFastAdd(b, w);
  assert(scaleFastShown(b) == held);
  for (int i = 0; i < 16; i++) scaleFastAdd(b, 361.60f);
  assert(scaleFastShown(b) > held + 0.05f);                 // it moved
  assert(fabsf(scaleFastShown(b) - 361.60f) < SCALE_SHOWN_HOLD_G);  // trails by under 0.1 g
  scaleFastAdd(b, 0.1f);
  scaleFastAdd(b, 0.0f);
  assert(near(scaleFastShown(b), 0.0f));
  // A spool put down shows at once too, not held at the old value.
  scaleFastAdd(b, 500.0f);
  scaleFastAdd(b, 500.0f);
  assert(near(scaleFastShown(b), 500.0f));

  // A reset forgets everything.
  scaleFastReset(s);
  assert(!scaleFastHasValue(s));
  assert(!scaleFastSettled(s));
  return 0;
}
"""

with tempfile.TemporaryDirectory() as tmp:
    cpp = Path(tmp) / "t.cpp"
    binary = Path(tmp) / "t"
    cpp.write_text(source, encoding="utf-8")
    subprocess.run(["c++", "-std=c++17", f"-I{root / 'src'}", str(cpp),
                    str(root / "src" / "hardware" / "scale_filter.cpp"), "-o", str(binary)], check=True)
    subprocess.run([str(binary)], check=True)
print("scale fast strand: ok")
