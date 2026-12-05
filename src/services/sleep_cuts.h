#pragma once
// Bench switches for the deep sleep current: the reader, the NAU7802 and the
// display controller can each be switched off before deep sleep, so their
// share can be measured one at a time (bits in services/sleep_cut_rules.h,
// set over POST /api/sleepcuts behind the maintenance gate). Mask 0, the
// default, leaves deep sleep exactly as it was.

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
