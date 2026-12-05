#pragma once

#include <stdint.h>

// An optional SHT4x (SHT40, SHT41, SHT45) for the temperature and humidity of
// the room the filament is stored in. It sits on I2C_EXT beside the ADC and
// the NFC reader, at 0x44, 0x45 or 0x46 depending on the chip variant; no
// setting turns it on, a sensor that answers the boot scan is used.

struct ClimateReading {
  float temp_c;
  float rh_pct;
  uint32_t at_ms;   // millis() of the measurement
};

bool climateSensorPresent();
// The address it answered on, 0 when there is none.
uint8_t climateSensorAddress();
// The chip's serial number, 0 until it has been read.
uint32_t climateSensorSerial();
// The latest good reading. False until there is one, and again once the
// sensor is gone.
bool climateSensorReading(ClimateReading *out);

// Call from the loop task, which owns I2C_EXT. force looks for the sensor
// again in the last bus scan (boot and rescan); without it the call paces
// itself and returns at once unless a step is due, and a sensor that was
// seen and went away is probed again every few minutes. Never blocks: a
// command is sent on one pass and its answer read on a later one. Returns
// true when a new reading arrived or the sensor came or went.
bool climateSensorPoll(bool force = false);
