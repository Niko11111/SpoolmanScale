#include "climate_sensor.h"

#include <Arduino.h>
#include <Wire.h>

#include "app/app_state.h"
#include "app_config.h"
#include "hardware/i2c_scan.h"
#include "hardware/sd_logger.h"
#include "services/climate_store.h"
#include "services/sht4x_rules.h"

// Room climate changes over minutes, so one reading a minute is plenty. The
// measurement itself holds the bus for well under a millisecond: the command
// goes out on one loop pass, the answer is fetched on a later one.
#define CLIMATE_POLL_MS          60000UL
// The datasheet gives 8.3 ms for a high-repeatability measurement and about
// 1 ms for the serial number; the answer is fetched after this much.
#define CLIMATE_ANSWER_WAIT_MS   10UL
// Failed steps in a row before the sensor counts as gone. A rescan finds it
// again.
#define CLIMATE_MISS_LIMIT       3

enum ClimatePhase : uint8_t {
  CLIMATE_IDLE,
  CLIMATE_SERIAL_SENT,
  CLIMATE_MEASURE_SENT
};

static uint8_t s_addr = 0;
static uint32_t s_serial = 0;
static ClimatePhase s_phase = CLIMATE_IDLE;
static uint32_t s_phase_ms = 0;
static uint32_t s_last_ms = 0;
static uint8_t s_misses = 0;
static bool s_have_reading = false;
static ClimateReading s_reading = {};

bool climateSensorPresent() { return s_addr != 0; }
uint8_t climateSensorAddress() { return s_addr; }
uint32_t climateSensorSerial() { return s_serial; }

bool climateSensorReading(ClimateReading *out) {
  if (!s_addr || !s_have_reading) return false;
  *out = s_reading;
  return true;
}

static bool sendCommand(uint8_t cmd) {
  I2C_EXT.beginTransmission(s_addr);
  I2C_EXT.write(cmd);
  return I2C_EXT.endTransmission() == 0;
}

static bool readFrame(uint8_t frame[SHT4X_FRAME_LEN]) {
  if (I2C_EXT.requestFrom((int)s_addr, (int)SHT4X_FRAME_LEN) != SHT4X_FRAME_LEN) return false;
  for (uint8_t i = 0; i < SHT4X_FRAME_LEN; i++) frame[i] = (uint8_t)I2C_EXT.read();
  return true;
}

static void markGone() {
  logSDf("Climate: SHT4x at 0x%02X gone", s_addr);
  s_addr = 0;
  s_serial = 0;
  s_phase = CLIMATE_IDLE;
  s_misses = 0;
  s_have_reading = false;
  climateStoreRestartSmoothing();
}

static void countMiss(const char *what) {
  s_phase = CLIMATE_IDLE;
  s_last_ms = millis();
  logSDf("Climate: %s failed (%u/%u)", what, s_misses + 1, CLIMATE_MISS_LIMIT);
  if (++s_misses >= CLIMATE_MISS_LIMIT) markGone();
}

static void startPhase(uint8_t cmd, ClimatePhase phase, const char *what) {
  if (!sendCommand(cmd)) {
    countMiss(what);
    return;
  }
  s_phase = phase;
  s_phase_ms = millis();
}

// The first of the three addresses that answered the last scan.
static uint8_t foundAddress() {
  for (uint8_t a = I2C_ADDR_SHT4X_FIRST; a <= I2C_ADDR_SHT4X_LAST; a++) {
    if (i2cScanSaw(a)) return a;
  }
  return 0;
}

// Boot and rescan: take what the scan saw and start with the serial number.
static void detect() {
  const uint8_t addr = foundAddress();
  if (addr == s_addr) return;
  if (s_addr) markGone();
  if (!addr) return;
  s_addr = addr;
  s_misses = 0;
  logSDf("Climate: SHT4x answers at 0x%02X", addr);
  startPhase(SHT4X_CMD_READ_SERIAL, CLIMATE_SERIAL_SENT, "serial command");
}

static void finishSerial() {
  uint8_t frame[SHT4X_FRAME_LEN];
  if (!readFrame(frame) || !sht4xDecodeSerial(frame, &s_serial)) {
    countMiss("serial read");
    return;
  }
  s_misses = 0;
  logSDf("Climate: SHT4x serial 0x%08lX", (unsigned long)s_serial);
  // Straight on to the first reading rather than a minute later.
  startPhase(SHT4X_CMD_MEASURE_HIGH, CLIMATE_MEASURE_SENT, "measure command");
}

// True for a new reading, and for a miss that took the sensor away.
static bool finishMeasurement() {
  uint8_t frame[SHT4X_FRAME_LEN];
  Sht4xSample sample;
  if (!readFrame(frame) || !sht4xDecodeMeasurement(frame, &sample)) {
    countMiss("measurement");
    return s_addr == 0;
  }
  const bool first = !s_have_reading;
  s_misses = 0;
  s_phase = CLIMATE_IDLE;
  s_last_ms = millis();
  s_reading = { sample.temp_c, sample.rh_pct, s_last_ms };
  s_have_reading = true;
  climateStoreAdd(sample.temp_c, sample.rh_pct, s_last_ms);
  // The first reading at every level, so a boot log says the sensor works;
  // the rest, one a minute, only at verbose.
  if (first || sd_verbose) {
    logSDf("%sClimate: %.2f C, %.2f %%RH",
           first ? "" : "[verbose] ", sample.temp_c, sample.rh_pct);
  }
  return true;
}

bool climateSensorPoll(bool force) {
  if (force) detect();
  if (!s_addr) return false;

  const uint32_t now = millis();
  switch (s_phase) {
    case CLIMATE_SERIAL_SENT:
      if ((uint32_t)(now - s_phase_ms) >= CLIMATE_ANSWER_WAIT_MS) finishSerial();
      break;
    case CLIMATE_MEASURE_SENT:
      if ((uint32_t)(now - s_phase_ms) >= CLIMATE_ANSWER_WAIT_MS) return finishMeasurement();
      break;
    case CLIMATE_IDLE:
      if ((uint32_t)(now - s_last_ms) >= CLIMATE_POLL_MS) {
        // A serial number that did not come through at boot is asked again.
        if (!s_serial) startPhase(SHT4X_CMD_READ_SERIAL, CLIMATE_SERIAL_SENT, "serial command");
        else           startPhase(SHT4X_CMD_MEASURE_HIGH, CLIMATE_MEASURE_SENT, "measure command");
      }
      break;
  }
  return false;
}
