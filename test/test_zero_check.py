"""Compile the zero point rules (services/zero_check.cpp) and check them
against the numbers from Issue #102: a stored zero of -1514445 counts, an empty
pad at -96118 counts, a factor of -1156.58 counts per gram."""
import subprocess
import tempfile
from pathlib import Path

root = Path(__file__).parents[1]
source = r"""
#include "services/zero_check.h"
#include <cassert>
#include <cmath>

int main() {
  // Issue #102: the empty pad read -1226 g against the stored zero.
  const float issue_g = (-96118.0f - (-1514445.0f)) / -1156.58f;
  assert(std::fabs(issue_g - (-1226.3f)) < 0.5f);
  assert(zeroBootVerdict(issue_g, 1.0f, true, true) == ZERO_BOOT_SUSPECT);

  // Settled near zero, or a spool lying on the pad: fine.
  assert(zeroBootVerdict(0.0f, 0.5f, true, true) == ZERO_BOOT_OK);
  assert(zeroBootVerdict(-49.0f, 0.5f, true, true) == ZERO_BOOT_OK);
  assert(zeroBootVerdict(1233.0f, 0.5f, true, true) == ZERO_BOOT_OK);
  // Just below the bar.
  assert(zeroBootVerdict(-51.0f, 0.5f, true, true) == ZERO_BOOT_SUSPECT);

  // Not judged yet: window not full, or still moving.
  assert(zeroBootVerdict(issue_g, 0.0f, false, true) == ZERO_BOOT_WAIT);
  assert(zeroBootVerdict(issue_g, 40.0f, true, true) == ZERO_BOOT_WAIT);
  // A slightly restless cell, below the "noisy" bar, is still judged: left
  // waiting, the swapped-cell diagnosis would answer instead.
  assert(zeroBootVerdict(issue_g, 15.0f, true, true) == ZERO_BOOT_SUSPECT);
  assert(zeroBootVerdict(issue_g, 21.0f, true, true) == ZERO_BOOT_WAIT);
  // No calibration: grams mean nothing, never judged.
  assert(zeroBootVerdict(issue_g, 0.5f, true, false) == ZERO_BOOT_SKIP);

  // A tare with spool 68 on the pad: the new zero takes 1226 g away from the
  // zero of the empty pad.
  float g = 0.0f;
  assert(zeroShiftGrams(-1514445, -96118, -1156.58f, true, &g));
  assert(std::fabs(g - 1226.3f) < 0.5f);
  // The way back, taring the empty pad again: minus as much.
  assert(zeroShiftGrams(-96118, -1514445, -1156.58f, true, &g));
  assert(std::fabs(g + 1226.3f) < 0.5f);
  // An old zero read back from NVS can be anything: int32 extremes do not
  // overflow (in 32 bits this difference wraps to -1).
  assert(zeroShiftGrams(2147483647, -2147483647 - 1, 1.0f, true, &g));
  assert(g > 4.0e9f);
  // No usable factor: no number, and the output is left alone.
  g = 42.0f;
  assert(!zeroShiftGrams(100, 0, 1000.0f, false, &g));
  assert(!zeroShiftGrams(100, 0, 0.0f, true, &g));
  assert(g == 42.0f);
  return 0;
}
"""

with tempfile.TemporaryDirectory() as tmp:
    cpp = Path(tmp) / "t.cpp"
    binary = Path(tmp) / "t"
    cpp.write_text(source)
    subprocess.run(["c++", "-std=c++17", "-Wall", "-Wextra", "-Werror", "-I", str(root / "src"),
                    str(cpp), str(root / "src" / "services" / "zero_check.cpp"), "-o", str(binary)],
                   check=True)
    subprocess.run([str(binary)], check=True)
print("zero point rules: ok")
