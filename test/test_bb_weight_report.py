"""Compile the production rule for when the scale reports its live weight to
BamBuddy and check that a load which settles without moving is reported once,
so BamBuddy's scale page does not stay on "Settling..."."""
import subprocess
import tempfile
from pathlib import Path

root = Path(__file__).parents[1]
source = r'''
#include "services/bb_weight_report.h"
#include <cassert>

int main() {
  // Moved by the threshold or more: reported, whatever the settled flag says.
  assert(bbWeightReportDue(502.0f, 500.0f, false, false));
  assert(bbWeightReportDue(498.0f, 500.0f, true, true));
  // Within the threshold and the flag unchanged: nothing to say.
  assert(!bbWeightReportDue(501.5f, 500.0f, false, false));
  assert(!bbWeightReportDue(500.0f, 500.0f, true, true));
  // Within the threshold, the load came to rest: reported once.
  assert(bbWeightReportDue(500.4f, 500.0f, true, false));
  // Within the threshold, the flag flickered to moving: not reported, so a
  // spread around the settling threshold does not send every second.
  assert(!bbWeightReportDue(500.4f, 500.0f, false, true));
  return 0;
}
'''
with tempfile.TemporaryDirectory() as tmp:
    cpp = Path(tmp) / "test.cpp"
    cpp.write_text(source)
    binary = Path(tmp) / "test"
    subprocess.run(["c++", "-std=c++17", "-Wall", "-Wextra", "-Werror", "-I", str(root / "src"), str(cpp),
                    "-o", str(binary)], check=True)
    subprocess.run([str(binary)], check=True)
print("BamBuddy weight report tests passed")
