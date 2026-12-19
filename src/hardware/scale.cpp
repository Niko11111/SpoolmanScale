#include "scale.h"

#include <Adafruit_NAU7802.h>

#include "app_config.h"
#include "scale_hx711.h"
#include "scale_record.h"
#include "scale_rs485.h"
#include "scale_settle.h"

static Adafruit_NAU7802 nau;
// Kept so the address can be probed without the caller handing the bus in
// again - see scaleHardwarePresent().
static TwoWire* nau_wire = nullptr;

// Which ADC the last scaleHardwareBegin() settled on. A NAU7802 that answers
// always wins, so a device that has one behaves exactly as before; the HX711
// on pins 5/6 is only asked when nothing acknowledges 0x2A, and the RS485
// cell on J7 only when the HX711 did not answer either.
enum class ScaleAdc : uint8_t { None, Nau7802, Hx711, Rs485 };
static ScaleAdc s_adc = ScaleAdc::None;

// For a recording of every conversion (scale_record.h). The moving average
// keeps its own pace in app_loop.cpp; the conversions it skips are read in
// between, but never the one it is about to take. At 10 SPS a conversion
// lands every 100 ms: the one in the first half of the average's 200 ms is
// skipped by it and taken here, the one in the second half is left, so the
// average reads at the same moments as without a recording.
// Not asked before REC_POLL_FROM_MS after any read: asking every loop pass
// would only cost the I2C bus.
static constexpr uint32_t REC_POLL_FROM_MS = 80;
static constexpr uint32_t REC_LEAVE_FOR_AVERAGE_MS = SCALE_SAMPLE_MS / 2;
static uint32_t s_last_read_ms = 0;      // any read of a NAU7802 or HX711
static uint32_t s_last_average_ms = 0;   // the last one through scaleHardwareReadRaw()
static int32_t  s_last_raw = 0;          // the latest conversion read, any path

// A NAU7802 conversion fetched for the fast strand that the moving average
// has not taken yet. The average takes it on its 200 ms clock instead of
// waiting for the chip's next one, which would stretch its window from 1.6
// to about 1.73 s and change every rule that reads it.
static bool    s_unused_valid = false;
static int32_t s_unused_raw   = 0;

// Give up on the internal calibration after roughly three seconds. This used
// to retry forever, which hung the whole boot on a defective load cell or a
// loose cable: no display, no WiFi, no web interface, nothing but a device that
// looks dead. Returning false instead lets app_boot.cpp carry on without the
// scale, so display, NFC and the filament manager still work and the red SCL!
// in the header says what is wrong. Do not turn this back into a bare while.
#define CAL_MAX_ATTEMPTS  30
#define CAL_RETRY_DELAY_MS 100

static bool nauAcks() {
  if (!nau_wire) return false;
  nau_wire->beginTransmission(I2C_ADDR_NAU7802);
  return nau_wire->endTransmission() == 0;
}

static bool nauBegin(TwoWire* wire, void (*calibration_wait_cb)()) {
  if (!nau.begin(wire)) {
    Serial.println("NAU7802 answered but would not start");
    return false;
  }

  nau.setLDO(NAU7802_3V0);
  nau.setGain(NAU7802_GAIN_128);
  nau.setRate(NAU7802_RATE_10SPS);

  delay(300);
  for (int attempt = 0; attempt < CAL_MAX_ATTEMPTS; attempt++) {
    if (nau.calibrate(NAU7802_CALMOD_INTERNAL)) return true;
    if (calibration_wait_cb) {
      calibration_wait_cb();
    } else {
      Serial.println("Calibrate retry...");
      delay(CAL_RETRY_DELAY_MS);
    }
  }
  Serial.println("NAU7802 calibration timed out");
  return false;
}

bool scaleHardwareBegin(TwoWire* wire, void (*calibration_wait_cb)()) {
  nau_wire = wire;

  // A cell found before comes back on its own: the NAU7802 and HX711 probes
  // in front of it would only cost the loop time.
  if (s_adc == ScaleAdc::Rs485) {
    if (rs485CellBegin()) return true;
    s_adc = ScaleAdc::None;
    return false;
  }
  // Only a scale that has no ADC yet looks on J7. One that lost its NAU7802
  // or HX711 recovers exactly as before the RS485 cell existed.
  const bool try_rs485 = s_adc == ScaleAdc::None;

  // Asked separately so the two failure modes can be told apart. begin() also
  // returns false for a chip that answers and then refuses to start, and the
  // caller prints a different line for each.
  if (nauAcks()) {
    s_adc = ScaleAdc::Nau7802;
    return nauBegin(wire, calibration_wait_cb);
  }
  Serial.printf("NAU7802 does not acknowledge 0x%02X, trying HX711\n", I2C_ADDR_NAU7802);
  if (hx711Begin(calibration_wait_cb)) {
    s_adc = ScaleAdc::Hx711;
    return true;
  }
  if (try_rs485) {
    Serial.println("No HX711 on pins 5/6, trying an RS485 cell on J7");
    if (rs485CellBegin()) {
      s_adc = ScaleAdc::Rs485;
      return true;
    }
  }
  s_adc = ScaleAdc::None;
  return false;
}

// Nothing found yet: either one coming back counts, so the 5 s probe in the
// loop finds a plug pushed in later, whichever ADC is behind it.
bool scaleHardwarePresent() {
  switch (s_adc) {
    case ScaleAdc::Nau7802: return nauAcks();
    case ScaleAdc::Hx711:   return hx711Present();
    // Found at boot only: asking an empty J7 every five seconds would hold
    // the loop for each try. A cell plugged in later takes a restart.
    case ScaleAdc::Rs485:   return rs485CellPresent();
    default:                return nauAcks() || hx711Present();
  }
}

// True once the ADC has finished a new conversion. Reading without checking
// returns the previous sample again, which then enters the moving average a
// second time and weights it twice.
//
// The presence probe comes first. Without it this answers true for a chip that
// is not on the bus at all, because the failed register read is all ones and
// the conversion ready bit is one of them.
bool scaleHardwareAvailable() {
  switch (s_adc) {
    case ScaleAdc::Nau7802: return nauAcks() && (s_unused_valid || nau.available());
    case ScaleAdc::Hx711:   return hx711Available();
    case ScaleAdc::Rs485:   return rs485CellAvailable();
    default:                return false;
  }
}

static int32_t readLocalAdc() {
  s_last_read_ms = millis();
  s_last_raw = s_adc == ScaleAdc::Hx711 ? hx711ReadRaw() : nau.read();
  return s_last_raw;
}

// Also the tare and calibration paths read through here: in a recording
// their single reading shows as one of the average's, followed by the mark
// of the zero or the filter reset they cause.
int32_t scaleHardwareReadRaw() {
  if (s_adc == ScaleAdc::Rs485) return rs485CellReadRaw();
  if (s_unused_valid) {
    s_unused_valid = false;
    s_last_average_ms = millis();
    // Already in a recording of every conversion: only its flag changes.
    if (scaleRecordEveryConversion()) scaleRecordWindowLast(s_unused_raw);
    else scaleRecordSample(s_unused_raw, true);
    return s_unused_raw;
  }
  const int32_t raw = readLocalAdc();
  s_last_average_ms = s_last_read_ms;
  scaleRecordSample(raw, true);
  return raw;
}

bool scaleHardwareFastStrand() {
  return s_adc == ScaleAdc::Nau7802 || s_adc == ScaleAdc::Rs485;
}

bool scaleHardwareNeedsFactor() {
  return s_adc != ScaleAdc::Rs485;
}

bool scaleHardwareTakeConversion(int32_t* raw) {
  if (s_adc == ScaleAdc::Rs485) return rs485CellTakeFresh(raw);
  if (s_adc != ScaleAdc::Nau7802) return false;
  if (millis() - s_last_read_ms < REC_POLL_FROM_MS) return false;
  if (!nauAcks() || !nau.available()) return false;
  // The previous one, never taken by the average, stays in the recording
  // as a reading outside the window.
  s_unused_raw   = readLocalAdc();
  s_unused_valid = true;
  if (scaleRecordEveryConversion()) scaleRecordSample(s_unused_raw, false);
  *raw = s_unused_raw;
  return true;
}

bool scaleHardwareSettles() {
  return s_adc == ScaleAdc::Nau7802 || s_adc == ScaleAdc::Rs485;
}

// NAU7802: eight conversions on Gen 1 spanned up to about 270 counts at rest
// (0.22 g at factor 1199). RS485: the cell steps in 100 mg and barely moves.
static constexpr int32_t NAU_SETTLE_LIMIT_COUNTS = 400;
static constexpr int32_t RS485_SETTLE_LIMIT_MG = 300;

int32_t scaleHardwareSettleLimit() {
  return s_adc == ScaleAdc::Rs485 ? RS485_SETTLE_LIMIT_MG : NAU_SETTLE_LIMIT_COUNTS;
}

// Twelve intervals: the eight readings plus room for a reading late by a few.
static constexpr uint32_t RS485_SETTLE_AGE_INTERVALS = 12;

uint32_t scaleHardwareSettleMaxAgeMs() {
  if (s_adc != ScaleAdc::Rs485) return SCALE_SETTLE_MAX_AGE_MS;
  const uint32_t by_pace = RS485_SETTLE_AGE_INTERVALS * rs485CellSampleMs();
  return by_pace > SCALE_SETTLE_MAX_AGE_MS ? by_pace : SCALE_SETTLE_MAX_AGE_MS;
}

int32_t scaleHardwareLatestRaw() {
  if (s_adc == ScaleAdc::Nau7802) return s_last_raw;
  return scaleHardwareReadRaw();
}

// A conversion the moving average will not take, read only while a
// recording of every conversion runs. A NAU7802 has every conversion read
// by scaleHardwareTakeConversion() already.
static void recordSkippedConversion() {
  if (!scaleRecordRunning() || !scaleRecordEveryConversion()) return;
  if (s_adc != ScaleAdc::Hx711) return;
  const uint32_t now = millis();
  if (now - s_last_read_ms < REC_POLL_FROM_MS) return;
  if (now - s_last_average_ms >= REC_LEAVE_FOR_AVERAGE_MS) return;
  if (!scaleHardwareAvailable()) return;
  scaleRecordSample(readLocalAdc(), false);
}

bool scaleHardwarePowerDown() {
  if (s_adc == ScaleAdc::Hx711) return hx711PowerDown();
  if (s_adc != ScaleAdc::Nau7802 || !nauAcks()) return false;
  return nau.enable(false);
}

uint32_t scaleHardwareSampleMs() {
  return s_adc == ScaleAdc::Rs485 ? rs485CellSampleMs() : SCALE_SAMPLE_MS;
}

uint8_t scaleHardwareFilterSize() {
  return s_adc == ScaleAdc::Rs485 ? rs485CellFilterSize() : SCALE_FILTER_SIZE;
}

void scaleHardwareTick() {
  if (s_adc == ScaleAdc::Rs485) {
    rs485CellTick();
    return;
  }
  scaleRecordTick();
  recordSkippedConversion();
}

const char* scaleHardwareName() {
  switch (s_adc) {
    case ScaleAdc::Nau7802: return "NAU7802";
    case ScaleAdc::Hx711:   return "HX711";
    case ScaleAdc::Rs485:   return "RS485";
    default:                return "no ADC";
  }
}
