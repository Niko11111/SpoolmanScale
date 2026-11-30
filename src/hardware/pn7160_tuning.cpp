#include "pn7160_tuning.h"

#include <string.h>

#include "services/prefs_store.h"

static const char* const PREF_KEY = "pn7160tune";

// PMU_CFG (A0 0E), 11 bytes. Bytes 2/3 are the VUP mode (01 CFG1, 02 CFG2),
// byte 7 the TX-LDO voltage, upper nibble in use (measured 28.11.2026:
// 0x22 gave 3.57 V at TVDD). The library writes
// 11 01 01 01 00 00 00 40 00 D0 0C.
static const uint8_t PMU_TX_4V5[] = {
  0x20, 0x02, 0x0F, 0x01, 0xA0, 0x0E, 0x0B,
  0x11, 0x01, 0x01, 0x01, 0x00, 0x00, 0x00, 0x33, 0x00, 0xD0, 0x0C};
static const uint8_t PMU_MINI[] = {
  0x20, 0x02, 0x0F, 0x01, 0xA0, 0x0E, 0x0B,
  0x11, 0x01, 0x02, 0x02, 0x00, 0x00, 0x1E, 0xB0, 0x00, 0xD0, 0x0C};

// The nine RF settings (A0 0D: length, transition id, register offset,
// value), laid out as the library writes its own, with the values read from
// the unused MINI (Notes/PN7160_Werkswerte_2026-11-28.txt).
static const uint8_t RF_MINI[] = {
  0x20, 0x02, 0x4C, 0x09,
  0xA0, 0x0D, 0x03, 0x78, 0x0D, 0x04,
  0xA0, 0x0D, 0x03, 0x78, 0x14, 0x04,
  0xA0, 0x0D, 0x06, 0x4C, 0x44, 0x65, 0x0A, 0x00, 0x00,
  0xA0, 0x0D, 0x06, 0x4C, 0x2D, 0x15, 0x34, 0x1F, 0x01,
  0xA0, 0x0D, 0x06, 0x82, 0x4A, 0x33, 0x07, 0x00, 0x07,
  0xA0, 0x0D, 0x06, 0x44, 0x44, 0x04, 0x04, 0xC4, 0x00,
  0xA0, 0x0D, 0x06, 0x46, 0x30, 0xB0, 0x00, 0x45, 0x00,
  0xA0, 0x0D, 0x06, 0x48, 0x30, 0xB0, 0x00, 0x45, 0x00,
  0xA0, 0x0D, 0x06, 0x4A, 0x30, 0x70, 0x00, 0x18, 0x00};

static const Pn7160Frame FRAMES_TX_4V5[] = {{PMU_TX_4V5, sizeof(PMU_TX_4V5)}};
static const Pn7160Frame FRAMES_MINI[] = {{PMU_MINI, sizeof(PMU_MINI)},
                                          {RF_MINI, sizeof(RF_MINI)}};

static const char* const NAMES[PN7160_TUNING_COUNT] = {"library", "tx45", "mini"};

static bool s_loaded = false;
static Pn7160Tuning s_tuning = PN7160_TUNING_LIBRARY;

Pn7160Tuning pn7160TuningGet() {
  if (!s_loaded) {
    const uint8_t stored = prefsGetUChar(PREF_KEY, PN7160_TUNING_LIBRARY);
    s_tuning = stored < PN7160_TUNING_COUNT ? (Pn7160Tuning)stored : PN7160_TUNING_LIBRARY;
    s_loaded = true;
  }
  return s_tuning;
}

bool pn7160TuningSet(Pn7160Tuning tuning) {
  if (tuning >= PN7160_TUNING_COUNT) return false;
  if (!prefsPutUChar(PREF_KEY, tuning)) return false;
  s_tuning = tuning;
  s_loaded = true;
  return true;
}

const char* pn7160TuningName(Pn7160Tuning tuning) {
  return tuning < PN7160_TUNING_COUNT ? NAMES[tuning] : "?";
}

bool pn7160TuningFromName(const char* name, Pn7160Tuning* out) {
  if (!name || !out) return false;
  for (uint8_t i = 0; i < PN7160_TUNING_COUNT; i++) {
    if (strcmp(name, NAMES[i]) == 0) {
      *out = (Pn7160Tuning)i;
      return true;
    }
  }
  return false;
}

const char* pn7160TuningNames() { return "library, tx45, mini"; }

size_t pn7160TuningFrames(Pn7160Tuning tuning, const Pn7160Frame** frames) {
  switch (tuning) {
    case PN7160_TUNING_TX_4V5:
      *frames = FRAMES_TX_4V5;
      return sizeof(FRAMES_TX_4V5) / sizeof(FRAMES_TX_4V5[0]);
    case PN7160_TUNING_MINI:
      *frames = FRAMES_MINI;
      return sizeof(FRAMES_MINI) / sizeof(FRAMES_MINI[0]);
    default:
      *frames = nullptr;
      return 0;
  }
}
