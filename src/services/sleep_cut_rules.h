#pragma once
// Which parts deep sleep switches off, as a bench mask (services/sleep_cuts.h,
// POST /api/sleepcuts). Pure logic, no hardware: test/test_sleep_cut_rules.py.
//
// Measured on the test WT32 (05.12.2026, USB meter, 5.18 V): the bare board
// sleeps at 0-20 mA, with a PN532 on the connector at 100 mA, whether or not
// the NFC wake was armed. The PN532 gets nothing before the sleep, so the
// loop's last tag search keeps its field on through it.

#include <stdint.h>

// Mask 0 is the sleep as it always was. Each bit can be measured on its own.
constexpr uint8_t SLEEP_CUT_READER      = 0x01;  // reader off unless it has to wake the scale
constexpr uint8_t SLEEP_CUT_SCALE       = 0x02;  // NAU7802 powered down, its LDO and the load cell with it
constexpr uint8_t SLEEP_CUT_PANEL       = 0x04;  // display controller to Sleep In
// With SLEEP_CUT_READER: a PN532 takes the PowerDown command even when its
// reset wire is verified, so the path of a scale without the wire can be
// measured on one that has it.
constexpr uint8_t SLEEP_CUT_READER_SOFT = 0x08;
constexpr uint8_t SLEEP_CUT_KNOWN       = SLEEP_CUT_READER | SLEEP_CUT_SCALE |
                                          SLEEP_CUT_PANEL | SLEEP_CUT_READER_SOFT;

enum class ReaderSleepAction : uint8_t {
  Leave,          // nothing, as before
  Pn532Rstpdn,    // RSTPDN (pin 7) held low: hard power down
  Pn532Command,   // PowerDown command over I2C, pin 7 untouched
  Pn7160Ven,      // VEN (pin 7) held low: hard power down
};

struct ReaderSleepFacts {
  uint8_t mask;
  bool wake_armed;            // the NFC wake left the reader searching
  bool reader_ready;          // the reader started and answers (nfc_ok)
  bool is_pn7160;             // the chip found at boot
  bool reset_wire_verified;   // the PN532's wire sits on RSTPDN, measured on this device
};

inline ReaderSleepAction readerSleepAction(const ReaderSleepFacts& f) {
  if (!(f.mask & SLEEP_CUT_READER)) return ReaderSleepAction::Leave;
  // An armed reader has to keep searching, or no tag can wake the scale.
  if (f.wake_armed) return ReaderSleepAction::Leave;
  // VEN is the PN7160's own enable input; low is off, whatever the chip is doing.
  if (f.is_pn7160) return ReaderSleepAction::Pn7160Ven;
  // Pin 7 is driven only where the probe found the wire on RSTPDN. On the old
  // wiring it meets an output of the module (hardware/pins.h).
  if (f.reset_wire_verified && !(f.mask & SLEEP_CUT_READER_SOFT)) {
    return ReaderSleepAction::Pn532Rstpdn;
  }
  // A command needs a chip that answers: one that does not may hold the bus.
  if (f.reader_ready) return ReaderSleepAction::Pn532Command;
  return ReaderSleepAction::Leave;
}

inline const char* readerSleepActionName(ReaderSleepAction a) {
  switch (a) {
    case ReaderSleepAction::Pn532Rstpdn:  return "PN532 RSTPDN held low";
    case ReaderSleepAction::Pn532Command: return "PN532 PowerDown command";
    case ReaderSleepAction::Pn7160Ven:    return "PN7160 VEN held low";
    default:                              return "left as it was";
  }
}
