"""Compile the production rule that shows a location name on the panel and the
label, and check the names Spooly sends (services/location_display_rules.h)."""
import subprocess
import tempfile
from pathlib import Path

root = Path(__file__).parents[1]
source = r"""
#include "services/location_display_rules.h"
#include <cassert>
#include <string>

static std::string shown(const char* in, size_t n = 64) {
  char out[64];
  locationForDisplay(in, out, n);
  return out;
}

int main() {
  // Spooly's compartments, read from its location list on 30.11.2026.
  assert(shown("Test \xC2\xB7 Fach 1") == "Test / Fach 1");
  assert(shown("Lager \xC2\xB7 Reihe 2 \xC2\xB7 Platz 3") == "Lager / Reihe 2 / Platz 3");

  // A name without a dot stays as it is, umlauts included.
  assert(shown("Keller") == "Keller");
  assert(shown("Trockenbox K\xC3\xBC" "che") == "Trockenbox K\xC3\xBC" "che");

  // Nothing to show.
  assert(shown(nullptr).empty());
  assert(shown("").empty());

  // Too little room: the copy ends before a character, never inside one.
  assert(shown("ab\xC3\xBC", 4) == "ab");
  assert(shown("ab\xC2\xB7" "c", 4) == "ab/");
  assert(shown("abc\xC2\xB7", 4) == "abc");

  // A broken byte is copied alone and does not swallow the next letters.
  assert(shown("a\xC3" "bc") == "a\xC3" "bc");
  return 0;
}
"""

with tempfile.TemporaryDirectory() as tmp:
    src = Path(tmp) / "t.cpp"
    exe = Path(tmp) / "t"
    src.write_text(source)
    subprocess.check_call(["c++", "-std=c++17", "-Wall", "-Wextra", "-Werror",
                           f"-I{root / 'src'}", str(src), "-o", str(exe)])
    subprocess.check_call([str(exe)])

print("location display: ok")
