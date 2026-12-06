"""Compile the production rules for what deep sleep switches off and check
them: mask 0 changes nothing, the default takes reader and panel but not the
NAU7802, an armed NFC wake keeps the reader on, a PN7160
goes off over VEN, a PN532 over RSTPDN only with its wire verified, otherwise
by command, and never a command to a reader that does not answer
(services/sleep_cut_rules.h)."""
import subprocess
import tempfile
from pathlib import Path

root = Path(__file__).parents[1]
source = r"""
#include "services/sleep_cut_rules.h"
#include <cassert>

using A = ReaderSleepAction;

static A act(uint8_t mask, bool armed, bool ready, bool pn7160, bool wire) {
  return readerSleepAction(ReaderSleepFacts{ mask, armed, ready, pn7160, wire });
}

int main() {
  // Mask 0: the sleep as it was, for every reader.
  for (int bits = 0; bits < 16; bits++) {
    assert(act(0, bits & 1, bits & 2, bits & 4, bits & 8) == A::Leave);
  }
  // Other bits alone do not touch the reader.
  assert(act(SLEEP_CUT_SCALE | SLEEP_CUT_PANEL, false, true, false, true) == A::Leave);
  assert(act(SLEEP_CUT_READER_SOFT, false, true, false, true) == A::Leave);

  // The default: the reader goes off and so does the panel, the NAU7802 stays on.
  static_assert(SLEEP_CUT_DEFAULT & SLEEP_CUT_READER, "default cuts the reader");
  static_assert(SLEEP_CUT_DEFAULT & SLEEP_CUT_PANEL, "default cuts the panel");
  static_assert(!(SLEEP_CUT_DEFAULT & SLEEP_CUT_SCALE), "default keeps the NAU7802");
  static_assert(!(SLEEP_CUT_DEFAULT & SLEEP_CUT_READER_SOFT), "default uses a verified wire");
  assert(act(SLEEP_CUT_DEFAULT, true, true, false, true) == A::Leave);
  assert(act(SLEEP_CUT_DEFAULT, true, true, true, false) == A::Leave);
  assert(act(SLEEP_CUT_DEFAULT, false, true, false, false) == A::Pn532Command);

  // Armed for the NFC wake: the reader keeps searching.
  assert(act(SLEEP_CUT_KNOWN, true, true, false, true) == A::Leave);
  assert(act(SLEEP_CUT_KNOWN, true, true, true, false) == A::Leave);

  // PN7160: VEN, ready or not.
  assert(act(SLEEP_CUT_READER, false, true, true, false) == A::Pn7160Ven);
  assert(act(SLEEP_CUT_READER, false, false, true, false) == A::Pn7160Ven);

  // PN532 with a verified wire: RSTPDN, also when it does not answer.
  assert(act(SLEEP_CUT_READER, false, true, false, true) == A::Pn532Rstpdn);
  assert(act(SLEEP_CUT_READER, false, false, false, true) == A::Pn532Rstpdn);
  // ... unless the command is asked for, which needs an answering chip.
  assert(act(SLEEP_CUT_READER | SLEEP_CUT_READER_SOFT, false, true, false, true) == A::Pn532Command);
  assert(act(SLEEP_CUT_READER | SLEEP_CUT_READER_SOFT, false, false, false, true) == A::Leave);

  // PN532 without a verified wire: pin 7 is never driven.
  assert(act(SLEEP_CUT_READER, false, true, false, false) == A::Pn532Command);
  assert(act(SLEEP_CUT_READER, false, false, false, false) == A::Leave);
  for (int bits = 0; bits < 16; bits++) {
    const A a = act((uint8_t)bits, false, true, false, false);
    assert(a != A::Pn532Rstpdn && a != A::Pn7160Ven);
  }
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
print("sleep cut rules ok")
