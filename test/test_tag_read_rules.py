"""Compile the Creality/Snapmaker mode rules and check them: which mode a
device starts with after the update, when the family's full path runs and when
the one try after a refused Bambu key may run (services/tag_read_rules.h)."""
import subprocess
import tempfile
from pathlib import Path

root = Path(__file__).parents[1]
source = r"""
#include "services/tag_read_rules.h"
#include <cassert>

int main() {
  // Never touched the old switch: automatic.
  assert(tagReadModeFromPrefs(false, 0, false, false) == TAG_READ_AUTO);
  // Had it on: stays on. Switched it off again: stays off.
  assert(tagReadModeFromPrefs(false, 0, true, true) == TAG_READ_ON);
  assert(tagReadModeFromPrefs(false, 0, true, false) == TAG_READ_OFF);
  // A stored mode wins over the old switch.
  assert(tagReadModeFromPrefs(true, TAG_READ_AUTO, true, true) == TAG_READ_AUTO);
  assert(tagReadModeFromPrefs(true, TAG_READ_OFF, false, false) == TAG_READ_OFF);
  assert(tagReadModeFromPrefs(true, TAG_READ_ON, true, false) == TAG_READ_ON);
  // A mode key that holds nonsense falls back as if it were missing.
  assert(tagReadModeFromPrefs(true, 7, true, true) == TAG_READ_ON);
  assert(tagReadModeFromPrefs(true, 7, false, false) == TAG_READ_AUTO);

  assert(tagReadActive(TAG_READ_ON, false) && tagReadActive(TAG_READ_ON, true));
  assert(!tagReadActive(TAG_READ_AUTO, false) && tagReadActive(TAG_READ_AUTO, true));
  assert(!tagReadActive(TAG_READ_OFF, false) && !tagReadActive(TAG_READ_OFF, true));

  assert(tagReadMayProbe(TAG_READ_AUTO, false));
  assert(!tagReadMayProbe(TAG_READ_AUTO, true));
  assert(!tagReadMayProbe(TAG_READ_ON, false) && !tagReadMayProbe(TAG_READ_OFF, false));
  return 0;
}
"""

with tempfile.TemporaryDirectory() as tmp:
    cpp = Path(tmp) / "t.cpp"
    binary = Path(tmp) / "t"
    cpp.write_text(source, encoding="utf-8")
    subprocess.run(["c++", "-std=c++17", f"-I{root / 'src'}", str(cpp), "-o", str(binary)], check=True)
    subprocess.run([str(binary)], check=True)
print("tag read rules: ok")
