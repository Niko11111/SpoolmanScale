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
// Failed measurements in a row before the sensor counts as gone.
#define CLIMATE_MISS_LIMIT       3
// A sensor seen since boot and then gone (a loose plug, a bus the NFC
// recovery had to reset) is looked for again this often. One address probe
// per address, the same as the fuel gauge does for a cell that went flat.
#define CLIMATE_REPROBE_MS       (5UL * 60UL * 1000UL)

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
static bool s_seen = false;
static uint32_t s_gone_ms = 0;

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
  s_gone_ms = millis();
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

// The first of the three addresses that answers: from the last bus scan, or
// probed now.
static uint8_t findAddress(bool from_scan) {
  for (uint8_t a = I2C_ADDR_SHT4X_FIRST; a <= I2C_ADDR_SHT4X_LAST; a++) {
    if (from_scan ? i2cScanSaw(a) : i2cPresent(I2C_EXT, a)) return a;
  }
  return 0;
}

static void startMeasurement() {
  startPhase(SHT4X_CMD_MEASURE_HIGH, CLIMATE_MEASURE_SENT, "measure command");
}

// The serial number is asked once per attach and never counts as a miss: a
// chip that measures but will not tell it is still a sensor.
static void attach(uint8_t addr) {
  s_addr = addr;
  s_misses = 0;
  s_seen = true;
  logSDf("Climate: SHT4x answers at 0x%02X", addr);
  if (!sendCommand(SHT4X_CMD_READ_SERIAL)) {
    logSD("Climate: serial command not taken, measuring without it");
    startMeasurement();
    return;
  }
  s_phase = CLIMATE_SERIAL_SENT;
  s_phase_ms = millis();
}

// Boot and rescan: take what the scan saw. Not while a command is out: the
// chip does not acknowledge its address while it measures, and a scan in
// those 10 ms would read as the sensor gone.
static void detect() {
  if (s_phase != CLIMATE_IDLE) return;
  const uint8_t addr = findAddress(true);
  if (addr == s_addr) return;
  if (s_addr) markGone();
  if (addr) attach(addr);
}

static void reprobe(uint32_t now) {
  if (!s_seen || (uint32_t)(now - s_gone_ms) < CLIMATE_REPROBE_MS) return;
  s_gone_ms = now;
  const uint8_t addr = findAddress(false);
  if (addr) attach(addr);
}

static void finishSerial() {
  uint8_t frame[SHT4X_FRAME_LEN];
  if (readFrame(frame) && sht4xDecodeSerial(frame, &s_serial)) {
    logSDf("Climate: SHT4x serial 0x%08lX", (unsigned long)s_serial);
  } else {
    s_serial = 0;
    logSD("Climate: serial read failed, measuring without it");
  }
  // Straight on to the first reading rather than a minute later.
  startMeasurement();
}

// True for a new reading.
static bool finishMeasurement() {
  uint8_t frame[SHT4X_FRAME_LEN];
  Sht4xSample sample;
  if (!readFrame(frame) || !sht4xDecodeMeasurement(frame, &sample)) {
    countMiss("measurement");
    return false;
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

static bool step(uint32_t now) {
  switch (s_phase) {
    case CLIMATE_SERIAL_SENT:
      if ((uint32_t)(now - s_phase_ms) >= CLIMATE_ANSWER_WAIT_MS) finishSerial();
      return false;
    case CLIMATE_MEASURE_SENT:
      return (uint32_t)(now - s_phase_ms) >= CLIMATE_ANSWER_WAIT_MS && finishMeasurement();
    case CLIMATE_IDLE:
      if ((uint32_t)(now - s_last_ms) >= CLIMATE_POLL_MS) startMeasurement();
      return false;
  }
  return false;
}

bool climateSensorPoll(bool force) {
  const bool was_present = s_addr != 0;
  const uint32_t now = millis();
  if (force)        detect();
  else if (!s_addr) reprobe(now);
  const bool reading = s_addr && step(now);
  return reading || was_present != (s_addr != 0);
}
