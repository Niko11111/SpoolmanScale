"""Compile the production accuracy rules and pin the repeatability verdict:
the spread boundaries (<= 1 g good, <= 3 g slight, above large, up to a 2 kg
cell and not set; scaled by size above it) and the peak
to peak spread itself, including negative readings (services/accuracy_rules.h)."""
import subprocess
import tempfile
from pathlib import Path

root = Path(__file__).parents[1]
source = r"""
#include "services/accuracy_rules.h"
#include <cassert>
#include <cstdio>

int main() {
  // Verdict boundaries, exactly at the thresholds, on a 2 kg cell.
  assert(accuracyVerdict(0.0f, 2) == ACCURACY_GOOD);
  assert(accuracyVerdict(1.0f, 2) == ACCURACY_GOOD);
  assert(accuracyVerdict(1.01f, 2) == ACCURACY_SLIGHT);
  assert(accuracyVerdict(3.0f, 2) == ACCURACY_SLIGHT);
  assert(accuracyVerdict(3.01f, 2) == ACCURACY_LARGE);
  assert(accuracyVerdict(120.0f, 2) == ACCURACY_LARGE);
  // Not set and a 1 kg cell judge like the 2 kg one.
  assert(accuracyVerdict(1.0f, 0) == ACCURACY_GOOD && accuracyVerdict(1.01f, 0) == ACCURACY_SLIGHT);
  assert(accuracyVerdict(1.0f, 1) == ACCURACY_GOOD && accuracyVerdict(3.01f, 1) == ACCURACY_LARGE);
  // A 5 kg cell: 2.5 g good, 7.5 g slight; a 20 kg cell ten times the base.
  assert(accuracyVerdict(2.5f, 5) == ACCURACY_GOOD);
  assert(accuracyVerdict(2.6f, 5) == ACCURACY_SLIGHT);
  assert(accuracyVerdict(7.5f, 5) == ACCURACY_SLIGHT);
  assert(accuracyVerdict(7.6f, 5) == ACCURACY_LARGE);
  assert(accuracyVerdict(10.0f, 20) == ACCURACY_GOOD);
  assert(accuracyVerdict(30.1f, 20) == ACCURACY_LARGE);

  // The overall verdict takes the worse of load and zero spread.
  assert(accuracyOverall(0.5f, 0.5f, 2) == ACCURACY_GOOD);
  assert(accuracyOverall(0.5f, 2.0f, 2) == ACCURACY_SLIGHT);
  assert(accuracyOverall(4.0f, 0.2f, 2) == ACCURACY_LARGE);
  assert(accuracyOverall(2.0f, 2.0f, 5) == ACCURACY_GOOD);

  // Spread: max - min, negative readings count as themselves.
  const float five[5] = { 100.0f, 100.6f, 100.2f, 100.8f, 100.1f };
  const float spread = accuracySpreadG(five, 5);
  assert(spread > 0.79f && spread < 0.81f);   // 100.8 - 100.0
  const float negatives[3] = { -2.0f, 1.0f, -1.0f };
  assert(accuracySpreadG(negatives, 3) == 3.0f);
  assert(accuracySpreadG(five, 0) == 0.0f);
  assert(accuracySpreadG(five, 1) == 0.0f);

  // A single steady reading: zero spread, verdict good.
  const float same[ACCURACY_CYCLES] = { 42.0f, 42.0f, 42.0f, 42.0f, 42.0f };
  assert(accuracyVerdict(accuracySpreadG(same, ACCURACY_CYCLES), 2) == ACCURACY_GOOD);
  std::printf("accuracy rules ok\n");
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
print("accuracy rules ok")
