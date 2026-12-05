"""Compile the production mapping from backend to mark and check that every
local backend and every partner profile has its own mark, and that a server
the user enters and an unknown value have none (services/backend_marks.h)."""
import subprocess
import tempfile
from pathlib import Path

root = Path(__file__).parents[1]
source = r"""
#include "services/backend_marks.h"
#include <cassert>

int main() {
  // Each local backend shows its own mark on its tab.
  assert(backendModeMark(BACKEND_SPOOLMAN) == BACKEND_MARK_SPOOLMAN);
  assert(backendModeMark(BACKEND_FILAMAN) == BACKEND_MARK_FILAMAN);
  assert(backendModeMark(BACKEND_BAMBUDDY) == BACKEND_MARK_BAMBUDDY);
  assert(backendModeMark((BackendMode)7) == BACKEND_MARK_NONE);

  // Profile 0 is Spoolman as it always was; the partner has its own mark.
  assert(backendProfileMark(BP_SPOOLMAN) == BACKEND_MARK_SPOOLMAN);
  assert(backendProfileMark(BP_SPOOLY) == BACKEND_MARK_SPOOLY);

  // A server the user enters is nobody's in particular.
  assert(backendProfileMark(BP_OTHER) == BACKEND_MARK_NONE);
  assert(backendProfileMark(BP_COUNT) == BACKEND_MARK_NONE);
  assert(backendProfileMark(0xFF) == BACKEND_MARK_NONE);
  return 0;
}
"""

with tempfile.TemporaryDirectory() as tmp:
    cpp = Path(tmp) / "t.cpp"
    binary = Path(tmp) / "t"
    cpp.write_text(source, encoding="utf-8")
    subprocess.run(["c++", "-std=c++17", f"-I{root / 'src'}", str(cpp), "-o", str(binary)], check=True)
    subprocess.run([str(binary)], check=True)
print("backend marks: ok")
