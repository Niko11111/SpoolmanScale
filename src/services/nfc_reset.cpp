#include "nfc_reset.h"

#include <Arduino.h>

#include "hardware/nfc.h"
#include "hardware/pins.h"
#include "hardware/sd_logger.h"
#include "services/prefs_store.h"

// NVS keys. Preferences keys are limited to 15 characters.
#define KEY_VERIFIED   "rst_ok"
#define KEY_RECOVERY   "rst_recov"
#define KEY_NEVER      "rst_never"
#define KEY_BOOTS      "rst_boots"
#define KEY_DUE_AT     "rst_due_at"

// How long "later" lasts. Boots rather than days: the clock needs NTP and a
// scale that sits unplugged between prints would otherwise be nagged on the
// strength of wall time it never experienced.
#define HINT_DEFER_BOOTS  20

// Held low for long enough to cover one I2C transaction and no longer. The
// PN532 needs 20 ns on RSTPD_N, the measurement needs a round trip.
#define PROBE_HOLD_MS   5
#define PROBE_SETTLE_MS 100

static bool     s_verified = false;
static bool     s_recovery = false;
static bool     s_never    = false;
static uint32_t s_boots    = 0;
static uint32_t s_due_at   = 0;
static uint32_t s_probe_runs = 0;   // this boot, for the web page's answer
static NfcResetOutcome s_last_outcome = NFC_RESET_SKIPPED;

void nfcResetLoad() {
  s_verified = prefsGetBool(KEY_VERIFIED, false);
  s_recovery = prefsGetBool(KEY_RECOVERY, false);
  s_never    = prefsGetBool(KEY_NEVER,    false);
  s_boots    = prefsGetUInt(KEY_BOOTS,   0) + 1;
  s_due_at   = prefsGetUInt(KEY_DUE_AT,  0);
  prefsPutUInt(KEY_BOOTS, s_boots);
}

int8_t nfcResetPinForBoot() {
  return s_verified ? hw_pins::PN532_RESET_WIRE : hw_pins::PN532_RESET_SAFE;
}

bool nfcResetVerified() { return s_verified; }

uint32_t nfcResetProbeRuns() { return s_probe_runs; }

NfcResetOutcome nfcResetLastOutcome() { return s_last_outcome; }

static NfcResetOutcome probeOnce() {
  // Pin 7 is the PN7160's VEN: holding it low switches the reader off, and the
  // verdict would be written for a PN532 that is not there.
  if (nfcChip() == NFC_CHIP_PN7160) {
    logSD("NFC reset probe: skipped, the reader is a PN7160");
    return NFC_RESET_SKIPPED;
  }
  const int8_t wire = hw_pins::PN532_RESET_WIRE;

  // Open drain: the pin sinks and never sources, so on a device that still has
  // the wire on the module's output there is no contention to speak of.
  pinMode(wire, OUTPUT_OPEN_DRAIN);
  digitalWrite(wire, LOW);
  delay(PROBE_HOLD_MS);
  const bool answered_while_held = nfcHardwarePing();
  digitalWrite(wire, HIGH);
  pinMode(wire, INPUT);
  delay(PROBE_SETTLE_MS);

  // Whatever the verdict, the reader has to be usable again afterwards. A
  // probe that leaves the scale worse off than it found it is not a probe.
  uint32_t version = 0;
  const bool back = nfcHardwareReinit(&version);

  // A reader that does not come back says nothing about the wire: silent
  // while held and silent after is what a loose cable looks like too. The
  // stored verdict stays, or a verified line would be revoked, and waking by
  // tag locked, for a fault somewhere else.
  if (!back) {
    logSDf("NFC reset probe: held=%s after=silent -> reader not answering, verdict kept",
           answered_while_held ? "answers" : "silent");
    return NFC_RESET_NO_READER;
  }
  const bool works = !answered_while_held;
  if (works != s_verified) {
    s_verified = works;
    prefsPutBool(KEY_VERIFIED, works);
  }

  logSDf("NFC reset probe: held=%s after=%s fw=0x%08lX -> %s",
         answered_while_held ? "answers" : "silent",
         back ? "answers" : "silent", (unsigned long)version,
         works ? "line works" : "no effect");
  return works ? NFC_RESET_WORKS : NFC_RESET_NO_EFFECT;
}

NfcResetOutcome nfcResetSelfTest() {
  s_probe_runs++;
  s_last_outcome = probeOnce();
  return s_last_outcome;
}

bool nfcReaderNeededRecovery() { return s_recovery; }

void nfcReaderNoteRecovery() {
  if (s_recovery) return;   // one write, not one per stumble
  s_recovery = true;
  prefsPutBool(KEY_RECOVERY, true);
}

bool nfcResetHintDue() {
  if (nfcChip() == NFC_CHIP_PN7160) return false;   // the hint is about the PN532's wire
  if (s_verified) return false;   // nothing left to tell them
  if (s_never)    return false;
  if (!s_recovery) return false;  // the modification would buy them nothing yet
  return s_boots >= s_due_at;
}

void nfcResetHintLater() {
  s_due_at = s_boots + HINT_DEFER_BOOTS;
  prefsPutUInt(KEY_DUE_AT, s_due_at);
}

void nfcResetHintNever() {
  s_never = true;
  prefsPutBool(KEY_NEVER, true);
}
