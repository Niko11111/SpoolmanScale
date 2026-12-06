#pragma once

// The wake test (Notes, PN7160 6.11): can a tag put on the reader wake the
// scale from deep sleep over connector pin 8 (GPIO 21)? On unless switched off
// on the settings page (web/pages/page_config.cpp); off, nothing here does
// anything and deep sleep is exactly what it was. Touch (ext0) wakes as before either way.
//
// Before sleeping: the reader is left searching (nfcArmForWake()), pin 7
// (GPIO 14, the PN532's RSTPDN, the PN7160's VEN) is held high through the
// sleep, and ext1 waits on GPIO 21 - for a high level on a PN7160, whose IRQ
// is active high, a low one on a PN532. A PN532 is armed only with its reset
// wire verified. After waking: the hold is released, the pin handed back, the
// cause and pin are logged, and a PN532 is switched off and on over pin 7.

#include <stdint.h>

bool nfcWakeTestEnabled();
void nfcWakeTestSet(bool on);
// Whether the reader can wake the scale at all: a PN7160 always, a PN532 only
// with its reset wire verified (it has to be switched off and on over pin 7
// after the wake). The settings switch is locked while this is false.
bool nfcWakeAvailable();

// Right before deep sleep, ahead of displayPrepareDeepSleep(). True when it
// left the reader on for the wake (pin 7 held high), whether or not the
// search was acknowledged.
bool nfcWakeTestBeforeSleep();
// Early in appSetup(), before the reader is brought up: a held VEN cannot be
// pulsed. Logs nothing after a cold boot.
void nfcWakeTestAfterBoot();
// The cause of the last wake as text for the web ("ext1 GPIO21"), or "".
const char* nfcWakeTestLastWake();

