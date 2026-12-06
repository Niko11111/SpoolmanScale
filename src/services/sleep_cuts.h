#pragma once
// What is switched off before deep sleep: the reader, the load cell ADC
// (NAU7802 or HX711) and the display controller (bits in services/sleep_cut_rules.h). The default,
// SLEEP_CUT_DEFAULT, takes the reader and the panel; a reader armed for the
// NFC wake always stays on. POST /api/sleepcuts behind the maintenance gate
// stores another mask for measuring, mask 0 is the sleep as it was before.

#include <Wire.h>
#include <stdint.h>

uint8_t sleepCutsMask();
// Stores the mask. False, and nothing stored, for a bit outside SLEEP_CUT_KNOWN.
bool sleepCutsSet(uint8_t mask);

// Right before deep sleep: after nfcWakeTestBeforeSleep(), whose answer is
// wake_armed, and ahead of displayPrepareDeepSleep(), which freezes the pins.
void sleepCutsBeforeSleep(bool wake_armed);

// Early in appSetup(), right after I2C_EXT.begin() and before the boot scan:
// a reader switched off for the sleep has to answer that scan again, or the
// boot does not find it. Does nothing unless the last sleep switched it off.
void sleepCutsAfterBoot(TwoWire& wire);
