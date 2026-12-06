#pragma once

#include <Arduino.h>
#include <Wire.h>
#include <stdint.h>

bool scaleHardwareBegin(TwoWire* wire, void (*calibration_wait_cb)() = nullptr);

// Does the ADC still acknowledge its address? Ask before trusting a reading:
// Adafruit_BusIO answers a failed transfer with -1, so every register of an
// absent NAU7802 reads back as all ones. available() sees the conversion ready
// bit set forever and read() returns a sample of -1, and neither can tell the
// caller that the chip is gone.
bool scaleHardwarePresent();

bool scaleHardwareAvailable();
int32_t scaleHardwareReadRaw();
// "NAU7802", "HX711" or "no ADC": which one the last scaleHardwareBegin() found,
// for log lines.
const char* scaleHardwareName();

// Before deep sleep: a NAU7802 powers down its analog and digital part, which
// switches off its LDO and with it the load cell's excitation. The next boot's
// begin() resets, powers up and calibrates it as on any start. An HX711 gets
// SCK held high (hx711PowerDown()). False for no ADC: nothing is done then.
bool scaleHardwarePowerDown();
