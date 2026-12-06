#pragma once

#include <stdint.h>

#include "services/label_layout.h"

// ============================================================
//  WHAT BRINGS A LEFT-OFF QR CODE BACK
//
//  A label whose code does not fit beside its text is printed
//  without it. The print sheet, the print card and the browser
//  then name one change that makes it fit: another arrangement,
//  the other orientation, or, when none does, a larger label.
//  Which changes are tried, in which order, and which one is
//  named is decided here; whether one fits is measured by the
//  renderer (labelCodeDrawn()). Pure logic: no Arduino, no state.
// ============================================================

enum LabelQrFix : uint8_t {
  QR_FIX_NONE = 0,     // the code is on the label, or the layout has none
  QR_FIX_COMPACT,      // the Compact arrangement
  QR_FIX_BIG_QR,       // the Large QR arrangement
  QR_FIX_UPRIGHT,      // the same arrangement upright
  QR_FIX_FLAT,         // the same arrangement flat
  QR_FIX_LARGER        // nothing on this stock: a larger label
};

#define QR_FIX_MAX_CANDIDATES 3

// The changes worth measuring, nearest to the chosen look first: Compact
// keeps every block of the standard one and only moves the maker, Large QR
// gives the code the full height, turning the label changes every line.
// The arrangement already chosen is not offered again. Returns how many.
inline int qrFixCandidates(uint8_t preset, bool portrait, LabelQrFix out[QR_FIX_MAX_CANDIDATES]) {
  int n = 0;
  if (preset != LABEL_PRESET_COMPACT) out[n++] = QR_FIX_COMPACT;
  if (preset != LABEL_PRESET_BIG_QR) out[n++] = QR_FIX_BIG_QR;
  out[n++] = portrait ? QR_FIX_FLAT : QR_FIX_UPRIGHT;
  return n;
}

// The layout a change stands for: the arrangement swapped or the label turned,
// everything else as chosen.
inline LabelLayout qrFixApply(LabelLayout layout, LabelQrFix fix) {
  switch (fix) {
    case QR_FIX_COMPACT: layout.preset = LABEL_PRESET_COMPACT; break;
    case QR_FIX_BIG_QR:  layout.preset = LABEL_PRESET_BIG_QR; break;
    case QR_FIX_UPRIGHT: layout.options |= 1u << LO_PORTRAIT; break;
    case QR_FIX_FLAT:    layout.options &= ~(1u << LO_PORTRAIT); break;
    default: break;
  }
  return layout;
}

// The change to name, from the candidates and whether the code fits with each:
// the first that fits, else a larger label.
inline LabelQrFix qrFixPick(const LabelQrFix* candidates, const bool* fits, int n) {
  for (int i = 0; i < n; i++)
    if (fits[i]) return candidates[i];
  return QR_FIX_LARGER;
}
