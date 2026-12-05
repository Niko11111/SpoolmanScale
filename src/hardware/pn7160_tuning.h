#pragma once

#include <stddef.h>
#include <stdint.h>

// ============================================================
//  PN7160 TRANSMITTER TUNING (bench setting)
//
//  The Elechouse library writes NXP's values for the OM27160 demo kit at
//  every start: the transmitter supply (PMU_CFG A0 0E) and nine RF settings
//  (A0 0D). Measured on 28.11.2026 they are not what Elechouse ships: an
//  unused MINI came with CFG2 and 4.7 V and other RF values, and on the large
//  module the library's 4.75 V ask leaves TVDD at 4.55-4.60 V with VANT
//  4.65-4.80 V, closer than the 0.3 V NXP asks for.
//
//  A setting other than the library's is written right after the library's
//  own, in hardware/nfc_pn7160.cpp, and the chip is reset so it applies.
//  It exists to compare readers at the edge of the field (stage 6 of the
//  PN532 hardening plan in Notes), not as a user option: kept in NVS, changed
//  over a maintenance route, taking effect at the next start.
// ============================================================

enum Pn7160Tuning : uint8_t {
  PN7160_TUNING_LIBRARY = 0,   // what the library writes, nothing added
  PN7160_TUNING_TX_4V5  = 1,   // the library's values with the TX-LDO at 4.5 V (0x33)
  PN7160_TUNING_MINI    = 2,   // PMU_CFG and RF values as an unused MINI came
  PN7160_TUNING_COUNT
};

// One CORE_SET_CONFIG command, ready to send.
struct Pn7160Frame {
  const uint8_t* data;
  uint8_t len;
};

// The stored setting, read from NVS once.
Pn7160Tuning pn7160TuningGet();
// Stores the setting for the next start. False when NVS refused it.
bool pn7160TuningSet(Pn7160Tuning tuning);

// "library", "tx45", "mini".
const char* pn7160TuningName(Pn7160Tuning tuning);
// The setting a name stands for; false for an unknown name.
bool pn7160TuningFromName(const char* name, Pn7160Tuning* out);
// The names, comma separated, for an error answer.
const char* pn7160TuningNames();

// The frames to send after the library's settings, in order, and how many.
// None for the library setting.
size_t pn7160TuningFrames(Pn7160Tuning tuning, const Pn7160Frame** frames);
