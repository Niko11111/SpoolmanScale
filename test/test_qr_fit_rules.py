"""Compile the production rules for a QR code left off a label and check which
change the scale names to bring it back (services/qr_fit_rules.h)."""
import subprocess
import tempfile
from pathlib import Path

root = Path(__file__).parents[1]
source = r"""
#include "services/qr_fit_rules.h"
#include <cassert>

static int count(uint8_t preset, bool portrait, LabelQrFix* out) {
  return qrFixCandidates(preset, portrait, out);
}

int main() {
  LabelQrFix c[QR_FIX_MAX_CANDIDATES];

  // Standard and flat: Compact first, then Large QR, then upright.
  assert(count(LABEL_PRESET_STANDARD, false, c) == 3);
  assert(c[0] == QR_FIX_COMPACT && c[1] == QR_FIX_BIG_QR && c[2] == QR_FIX_UPRIGHT);
  // Upright already: the other way round is offered.
  assert(count(LABEL_PRESET_STANDARD, true, c) == 3);
  assert(c[2] == QR_FIX_FLAT);
  // The arrangement already chosen is not offered again.
  assert(count(LABEL_PRESET_COMPACT, false, c) == 2);
  assert(c[0] == QR_FIX_BIG_QR && c[1] == QR_FIX_UPRIGHT);
  assert(count(LABEL_PRESET_BIG_QR, true, c) == 2);
  assert(c[0] == QR_FIX_COMPACT && c[1] == QR_FIX_FLAT);
  assert(count(LABEL_PRESET_MATERIAL_BIG, false, c) == 3);

  // The first change that fits is named, in the candidates' order.
  count(LABEL_PRESET_STANDARD, false, c);
  { const bool f[] = { true, true, true };  assert(qrFixPick(c, f, 3) == QR_FIX_COMPACT); }
  { const bool f[] = { false, true, true }; assert(qrFixPick(c, f, 3) == QR_FIX_BIG_QR); }
  { const bool f[] = { false, false, true }; assert(qrFixPick(c, f, 3) == QR_FIX_UPRIGHT); }
  // None fits on this stock: a larger label.
  { const bool f[] = { false, false, false }; assert(qrFixPick(c, f, 3) == QR_FIX_LARGER); }
  assert(qrFixPick(c, nullptr, 0) == QR_FIX_LARGER);

  // A change keeps everything else of the layout.
  LabelLayout l{ LABEL_PRESET_STANDARD, 0x1234u, (1u << LO_COLOR_NAME), 40 };
  LabelLayout a = qrFixApply(l, QR_FIX_COMPACT);
  assert(a.preset == LABEL_PRESET_COMPACT && a.fields == l.fields && a.options == l.options &&
         a.id_share == l.id_share);
  assert(qrFixApply(l, QR_FIX_BIG_QR).preset == LABEL_PRESET_BIG_QR);
  a = qrFixApply(l, QR_FIX_UPRIGHT);
  assert(a.preset == l.preset && a.options == ((1u << LO_COLOR_NAME) | (1u << LO_PORTRAIT)));
  a = qrFixApply(a, QR_FIX_FLAT);
  assert(a.options == (1u << LO_COLOR_NAME));
  // Nothing to change: the layout as it was.
  a = qrFixApply(l, QR_FIX_LARGER);
  assert(a.preset == l.preset && a.options == l.options);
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
print("test_qr_fit_rules: ok")
