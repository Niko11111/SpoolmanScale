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
// "NAU7802", "HX711", "RS485" or "no ADC": which one the last scaleHardwareBegin() found,
// for log lines.
const char* scaleHardwareName();

// Before deep sleep: a NAU7802 powers down its analog and digital part, which
// switches off its LDO and with it the load cell's excitation. The next boot's
// begin() resets, powers up and calibrates it as on any start. An HX711 gets
// SCK held high (hx711PowerDown()). False for no ADC: nothing is done then,
// and for an RS485 cell, which has no command to sleep and stays on J7's 5 V.
bool scaleHardwarePowerDown();

// How often the loop takes a reading and how many readings its average
// spans. A NAU7802, an HX711 and no ADC keep SCALE_SAMPLE_MS and
// SCALE_FILTER_SIZE; an RS485 cell filters in the beam and sets its own.
uint32_t scaleHardwareSampleMs();
uint8_t scaleHardwareFilterSize();

// The fast display strand (scale_filter.h): a NAU7802 and an RS485 cell. An
// HX711 keeps showing the moving average, as before.
bool scaleHardwareFastStrand();
// False for an RS485 cell, which reads milligrams: grams with the default
// factor, calibrated or not.
bool scaleHardwareNeedsFactor();
// Every conversion of a NAU7802, once, polled no sooner than 80 ms after the
// last read, or every fresh reading of an RS485 cell. The moving average takes
// the latest on its own clock through scaleHardwareReadRaw(). False when none
// is new, and always for an HX711.
bool scaleHardwareTakeConversion(int32_t* raw);
// The newest raw reading for a report on the side (BamBuddy): a NAU7802's
// latest conversion without touching the chip, which would take a conversion
// from the strands. Another ADC is read as before.
int32_t scaleHardwareLatestRaw();
// Tare and calibration wait for a steady pad (hardware/scale_settle.h): a
// NAU7802 and an RS485 cell. An HX711 keeps its single reading until its
// noise has been measured.
bool scaleHardwareSettles();
// The spread of SCALE_SETTLE_READINGS raw readings on a still pad stays
// under this: NAU7802 counts, RS485 milligrams.
int32_t scaleHardwareSettleLimit();
// How old the readings may be: SCALE_SETTLE_MAX_AGE_MS, more for an RS485 cell
// whose pace was slowed on the web page (8 readings span 7 intervals).
uint32_t scaleHardwareSettleMaxAgeMs();

// Every loop pass. Only an RS485 cell does anything here: its requests and
// answers run from this call alone. The other ADCs are left alone.
void scaleHardwareTick();
