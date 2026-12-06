#include "sleep_cuts.h"

#include <Arduino.h>
#include <driver/gpio.h>
#include <esp_attr.h>
#include <esp_sleep.h>

#include "app/app_state.h"
#include "app_config.h"
#include "hardware/display.h"
#include "hardware/nfc.h"
#include "hardware/pins.h"
#include "hardware/scale.h"
#include "hardware/sd_logger.h"
#include "services/nfc_reset.h"
#include "services/prefs_store.h"
#include "services/sleep_cut_rules.h"

#define KEY_SLEEP_CUTS "sleep_cuts"

// What the last sleep did to the reader, kept in RTC memory through deep sleep
// so the next boot undoes exactly that and nothing else. RTC_DATA_ATTR starts
// at zero after power-on; the tag guards against anything else left there.
static constexpr uint32_t SLEEP_CUT_RTC_TAG = 0x534C4350;   // "SLCP"
RTC_DATA_ATTR static uint32_t s_rtc_tag;
RTC_DATA_ATTR static uint8_t  s_rtc_reader_action;

// The PN532 needs about 2 ms after RSTPDN rises before it takes a command, as
// in nfc_pn532.cpp; the same margin here.
static constexpr uint32_t PN532_POWER_UP_MS = 10;
// Woken from its PowerDown by an I2C frame, the PN532 may stretch SCL while
// its oscillator starts, up to 2 ms (user manual 7.2.11), and refuse that
// first frame. The second probe, after this pause, should be answered.
static constexpr uint32_t PN532_I2C_WAKE_MS = 10;

uint8_t sleepCutsMask() { return prefsGetUChar(KEY_SLEEP_CUTS, SLEEP_CUT_DEFAULT) & SLEEP_CUT_KNOWN; }

bool sleepCutsSet(uint8_t mask) {
  if (mask & ~SLEEP_CUT_KNOWN) return false;
  prefsPutUChar(KEY_SLEEP_CUTS, mask);
  logSDf("Sleep cuts: mask set to 0x%02X", mask);
  return true;
}

// Pin 7 is an RTC pad, so gpio_hold_en() takes the RTC hold, which lasts
// through deep sleep on its own (as holdReaderPowered() in nfc_wake_test.cpp).
static void holdPin7Low() {
  pinMode(hw_pins::NFC_VEN, OUTPUT);
  digitalWrite(hw_pins::NFC_VEN, LOW);
  gpio_hold_en((gpio_num_t)hw_pins::NFC_VEN);
}

// True when the reader is off as intended, or was meant to stay as it was.
static bool switchReaderOff(ReaderSleepAction action) {
  switch (action) {
    case ReaderSleepAction::Pn532Rstpdn:
    case ReaderSleepAction::Pn7160Ven:
      holdPin7Low();
      return true;
    case ReaderSleepAction::Pn532Command:
      return nfcPn532PowerDown();
    default:
      return true;
  }
}

void sleepCutsBeforeSleep(bool wake_armed) {
  s_rtc_tag = 0;
  const uint8_t mask = sleepCutsMask();
  if (!mask) return;
  const char* scale = "left on";
  if (mask & SLEEP_CUT_SCALE) scale = scaleHardwarePowerDown() ? "ADC powered down" : "no ADC to power down";
  const char* panel = "left on";
  if (mask & SLEEP_CUT_PANEL) {
    displayPanelSleep();
    panel = "Sleep In";
  }
  // The reader last: the NAU7802 shares its bus, and whether a PN532 in hard
  // power down leaves that bus free is not known.
  const ReaderSleepAction action = readerSleepAction(ReaderSleepFacts{
      mask, wake_armed, nfc_ok, nfcChip() == NFC_CHIP_PN7160, nfcResetVerified()});
  const bool reader_ok = switchReaderOff(action);
  s_rtc_reader_action = (uint8_t)action;
  s_rtc_tag = SLEEP_CUT_RTC_TAG;
  logSDf("Sleep cuts 0x%02X: reader %s%s%s, scale %s (%s), panel %s", mask,
         readerSleepActionName(action), reader_ok ? "" : " (not confirmed)",
         wake_armed ? " (NFC wake armed)" : "", scale, scaleHardwareName(), panel);
}

// The first probe wakes the chip, the second shows whether it is back. The
// boot scan right after then finds it as on any start.
static void wakePn532OverI2c(TwoWire& wire) {
  wire.beginTransmission(I2C_ADDR_PN532);
  const uint8_t first = wire.endTransmission();
  delay(PN532_I2C_WAKE_MS);
  wire.beginTransmission(I2C_ADDR_PN532);
  const uint8_t second = wire.endTransmission();
  logSDf("Sleep cuts: PN532 woken over I2C, probes answered %u then %u (0 = acknowledged)",
         first, second);
}

void sleepCutsAfterBoot(TwoWire& wire) {
  if (s_rtc_tag != SLEEP_CUT_RTC_TAG) return;
  s_rtc_tag = 0;
  if (esp_sleep_get_wakeup_cause() == ESP_SLEEP_WAKEUP_UNDEFINED) return;
  switch ((ReaderSleepAction)s_rtc_reader_action) {
    case ReaderSleepAction::Pn532Rstpdn:
      gpio_hold_dis((gpio_num_t)hw_pins::NFC_VEN);
      pinMode(hw_pins::NFC_VEN, OUTPUT);
      digitalWrite(hw_pins::NFC_VEN, HIGH);
      delay(PN532_POWER_UP_MS);
      logSD("Sleep cuts: PN532 RSTPDN released and driven high");
      break;
    case ReaderSleepAction::Pn7160Ven:
      // The boot's PN7160 probe drives VEN high itself, as on a cold start.
      gpio_hold_dis((gpio_num_t)hw_pins::NFC_VEN);
      logSD("Sleep cuts: PN7160 VEN released");
      break;
    case ReaderSleepAction::Pn532Command:
      wakePn532OverI2c(wire);
      break;
    default:
      break;
  }
}
