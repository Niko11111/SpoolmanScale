"""Compile the production rule that picks the drying reminder's material row
and check that PCTG counts with PETG and no longer with PC, while the rows
everything else fell under stay as they were."""
import subprocess
import tempfile
from pathlib import Path

root = Path(__file__).parents[1]
source = r'''
#include "services/drying_material_rules.h"
#include <cassert>

// The list of services/drying_config.cpp.
static const char* ROWS[] = { "PLA", "PETG", "ABS", "ASA", "TPU", "PA", "PC" };
static const int N = 7;
enum { PLA, PETG, ABS, ASA, TPU, PA, PC };

static int row(const char* m) { return dryMaterialIndex(m, ROWS, N); }

int main() {
  // PCTG used to land under PC through the prefix; it counts with PETG.
  assert(row("PCTG") == PETG);
  assert(row("pctg") == PETG);
  assert(row("PCTG-CF") == PETG);
  // Polycarbonate itself stays where it was.
  assert(row("PC") == PC);
  assert(row("PC-CF") == PC);
  assert(row("PC+ABS") == PC);
  // Everything else as before, the prefix decides.
  assert(row("PLA") == PLA);
  assert(row("PLA Matte") == PLA);
  assert(row("PETG-CF") == PETG);
  assert(row("ABS-GF") == ABS);
  assert(row("ASA") == ASA);
  assert(row("TPU 95A") == TPU);
  assert(row("PAHT-CF") == PA);
  assert(row("PA6") == PA);
  // No row: no reminder, as before.
  assert(row("PVA") == -1);
  assert(row("") == -1);
  assert(row(nullptr) == -1);
  // An alias whose row is missing from the list falls back to the prefix.
  static const char* NO_PETG[] = { "PLA", "PC" };
  assert(dryMaterialIndex("PCTG", NO_PETG, 2) == 1);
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
print("Drying material row tests passed")
