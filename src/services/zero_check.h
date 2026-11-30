#pragma once

#include <stdint.h>

// ============================================================
//  ZERO POINT WATCH - pure rules, no Arduino, no LVGL
// ============================================================
//
// The zero point lives in NVS and is only read at boot; nothing tares on its
// own at start. A zero saved while a spool lay on the pad therefore survives
// every restart, and every spool weighed against it reads light by exactly
// that spool (Issue #102: a zero that held 1226 g filed a full spool as 0 g).
// These rules let the log say how much each new zero took away, and let the
// boot notice a stored zero that cannot be right.

// Below this the first settled reading after a boot cannot come from an empty
// pad: a load can only add weight, so a clearly negative number means the
// stored zero holds something that is no longer there. Positive readings are
// not judged, a spool may simply lie on the pad (Nikolai, 30.11.2026: 50 g).
#define ZERO_BOOT_NEGATIVE_G  -50.0f
// Peak to peak of the filter window that still counts as settled for that
// check. The same bar as DIAG_NOISE_G (diagnostics.cpp asserts it): a cell
// that swings by less is not "noisy", so it has to be judged here, or it waits
// for ever and the swapped-cell diagnosis takes over again. A pad being loaded
// or unloaded swings by hundreds of grams.
#define ZERO_BOOT_SPREAD_G    20.0f

enum ZeroBootVerdict : uint8_t {
  ZERO_BOOT_WAIT = 0,   // window not full or still moving: ask again later
  ZERO_BOOT_OK,         // settled and not below ZERO_BOOT_NEGATIVE_G
  ZERO_BOOT_SUSPECT,    // settled far below zero: the stored zero holds a load
  ZERO_BOOT_SKIP,       // no calibration, grams mean nothing: not judged
};

// Judges one sample of the moving average. `calibrated` is false while the
// factor is still the default, where a gram is not a gram.
ZeroBootVerdict zeroBootVerdict(float weight_g, float spread_g, bool window_full, bool calibrated);

// How many grams a new zero takes away: what the old zero read at the raw
// value that becomes the new one. A tare with a 1226 g spool on the pad
// removes 1226 g. False, and *grams untouched, when the factor cannot turn
// counts into grams.
bool zeroShiftGrams(int32_t new_zero, int32_t old_zero, float cal_factor, bool calibrated,
                    float *grams);
