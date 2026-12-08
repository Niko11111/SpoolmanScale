#pragma once

#include <stdint.h>

#include "services/label_layout.h"

// ============================================================
//  STEPPING THROUGH THE ARRANGEMENTS
//
//  The print sheet's arrows step to the previous or the next
//  arrangement, round past either end, and say where the
//  chosen one stands ("3 / 7"). A filament has no spool number
//  to print large, so its label offers no Big number
//  arrangement: the arrows step past those, and it counts 5.
//  Pure logic: no Arduino, no state.
// ============================================================

inline bool labelPresetOffered(uint8_t preset, LabelKind kind) {
  return preset < LABEL_PRESET_COUNT && !(kind == LABEL_KIND_FILAMENT && labelPresetIsBigId(preset));
}

// How many arrangements the kind offers.
inline uint8_t labelPresetCountFor(LabelKind kind) {
  uint8_t n = 0;
  for (uint8_t p = 0; p < LABEL_PRESET_COUNT; p++) n += labelPresetOffered(p, kind) ? 1 : 0;
  return n;
}

// Where the arrangement stands among those offered, counted from 1; 0 for
// one the kind does not offer.
inline uint8_t labelPresetPlace(uint8_t preset, LabelKind kind) {
  if (!labelPresetOffered(preset, kind)) return 0;
  uint8_t place = 0;
  for (uint8_t p = 0; p <= preset; p++) place += labelPresetOffered(p, kind) ? 1 : 0;
  return place;
}

// The next arrangement offered forward or back, round past either end.
inline uint8_t labelPresetStep(uint8_t preset, LabelKind kind, bool forward) {
  uint8_t p = preset < LABEL_PRESET_COUNT ? preset : (uint8_t)LABEL_PRESET_STANDARD;
  for (uint8_t i = 0; i < LABEL_PRESET_COUNT; i++) {
    p = (uint8_t)(forward ? (p + 1) % LABEL_PRESET_COUNT
                          : (p + LABEL_PRESET_COUNT - 1) % LABEL_PRESET_COUNT);
    if (labelPresetOffered(p, kind)) return p;
  }
  return LABEL_PRESET_STANDARD;
}
