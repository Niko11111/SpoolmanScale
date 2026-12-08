"""Compile the production rules for the print sheet's arrangement arrows and
check where each step lands, round past either end, and what the counter
says for a spool and for a filament label (services/label_preset_rules.h)."""
import subprocess
import tempfile
from pathlib import Path

root = Path(__file__).parents[1]
source = r"""
#include "services/label_preset_rules.h"
#include <cassert>

int main() {
  const LabelKind S = LABEL_KIND_SPOOL, F = LABEL_KIND_FILAMENT;

  // A spool offers all seven, a filament five: no spool number to print large.
  assert(labelPresetCountFor(S) == LABEL_PRESET_COUNT);
  assert(labelPresetCountFor(F) == LABEL_PRESET_COUNT - 2);

  // The counter counts from 1.
  assert(labelPresetPlace(LABEL_PRESET_STANDARD, S) == 1);
  assert(labelPresetPlace(LABEL_PRESET_BIG_ID_SIDE, S) == 7);
  assert(labelPresetPlace(LABEL_PRESET_TEXT_ONLY, F) == 5);
  assert(labelPresetPlace(LABEL_PRESET_BIG_ID, F) == 0);
  assert(labelPresetPlace(LABEL_PRESET_COUNT, S) == 0);

  // Forward and back, one step each.
  assert(labelPresetStep(LABEL_PRESET_STANDARD, S, true) == LABEL_PRESET_COMPACT);
  assert(labelPresetStep(LABEL_PRESET_COMPACT, S, false) == LABEL_PRESET_STANDARD);

  // Round past either end.
  assert(labelPresetStep(LABEL_PRESET_BIG_ID_SIDE, S, true) == LABEL_PRESET_STANDARD);
  assert(labelPresetStep(LABEL_PRESET_STANDARD, S, false) == LABEL_PRESET_BIG_ID_SIDE);

  // A filament steps past the Big number arrangements, both ways: back from
  // Standard lands on Text only, not on one that would turn into Standard again.
  assert(labelPresetStep(LABEL_PRESET_TEXT_ONLY, F, true) == LABEL_PRESET_STANDARD);
  assert(labelPresetStep(LABEL_PRESET_STANDARD, F, false) == LABEL_PRESET_TEXT_ONLY);

  // Seven steps forward bring a spool back where it started, five a filament,
  // and every step lands on one offered.
  for (int k = 0; k < LABEL_KIND_COUNT; k++) {
    const LabelKind kind = (LabelKind)k;
    uint8_t p = LABEL_PRESET_STANDARD;
    for (int i = 0; i < labelPresetCountFor(kind); i++) {
      p = labelPresetStep(p, kind, true);
      assert(labelPresetOffered(p, kind));
    }
    assert(p == LABEL_PRESET_STANDARD);
  }

  // Out of range, as from an old NVS value: from Standard.
  assert(labelPresetStep(200, S, true) == LABEL_PRESET_COMPACT);
  return 0;
}
"""

with tempfile.TemporaryDirectory() as tmp:
    cpp = Path(tmp) / "t.cpp"
    binary = Path(tmp) / "t"
    cpp.write_text(source, encoding="utf-8")
    subprocess.run(["c++", "-std=c++17", "-I", str(root / "src"), str(cpp), "-o", str(binary)],
                   check=True)
    subprocess.run([str(binary)], check=True)
print("test_label_preset_steps: ok")
