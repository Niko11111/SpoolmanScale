"""Compile the production rule that keeps automatic weighing from filing a
spool whose tag lies on the reader without the spool on the pad, and read it
back (services/auto_weight_state.cpp)."""
import subprocess
import tempfile
from pathlib import Path

root = Path(__file__).parents[1]
source = r"""
#include "services/auto_weight_state.h"
#include <cassert>

int main() {
  // A tag alone over an empty pad: too light, with or without a spool weight.
  assert(autoWeightPadTooLight(0.0f, 0.0f));
  assert(autoWeightPadTooLight(3.0f, 0.0f));
  assert(autoWeightPadTooLight(19.0f, 0.0f));
  assert(autoWeightPadTooLight(19.0f, 30.0f));
  // Without a stored spool weight the 20 g floor alone decides.
  assert(!autoWeightPadTooLight(20.0f, 0.0f));
  assert(!autoWeightPadTooLight(140.0f, 0.0f));
  // A spool tilted off the pad: 32 g gross against 207 g stored (spool 68).
  assert(autoWeightPadTooLight(32.0f, 207.0f));
  assert(autoWeightPadTooLight(99.0f, 207.0f));
  assert(!autoWeightPadTooLight(100.0f, 207.0f));
  // Half the stored weight, capped at 100 g: a 140 g cardboard spool where
  // 250 g is stored still counts, an almost empty 164 g one too.
  assert(!autoWeightPadTooLight(140.0f, 250.0f));
  assert(!autoWeightPadTooLight(120.0f, 1000.0f));
  assert(autoWeightPadTooLight(81.0f, 164.0f));
  assert(!autoWeightPadTooLight(82.0f, 164.0f));
  assert(!autoWeightPadTooLight(220.0f, 207.0f));
  return 0;
}
"""

with tempfile.TemporaryDirectory() as tmp:
    cpp = Path(tmp) / "t.cpp"
    binary = Path(tmp) / "t"
    cpp.write_text(source)
    subprocess.run(["c++", "-std=c++17", "-Wall", "-Wextra", "-Werror", "-I", str(root / "src"),
                    str(cpp), str(root / "src" / "services" / "auto_weight_state.cpp"), "-o", str(binary)],
                   check=True)
    subprocess.run([str(binary)], check=True)
print("auto weight pad rule: ok")
