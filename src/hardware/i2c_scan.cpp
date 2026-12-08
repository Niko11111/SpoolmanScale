#include "i2c_scan.h"

#include <stdio.h>

#ifndef SPOOLMANSCALE_SIM
#include <driver/gpio.h>
#endif

#include "app_config.h"

// 0x00-0x07 and 0x78-0x7F are reserved by the I2C specification. Probing them
// is not just pointless, it is how a scan puts a bus into a state that only a
// power cycle leaves again.
#define I2C_SCAN_FIRST  0x08
#define I2C_SCAN_LAST   0x77

static char scan_last[I2C_SCAN_LINE_LEN] = "not scanned";
// The addresses behind scan_last, for i2cScanSaw().
static uint8_t scan_found[I2C_SCAN_MAX_FOUND];
static uint8_t scan_found_n = 0;

uint8_t i2cScan(TwoWire &wire, uint8_t *found, uint8_t max_found) {
  if (!found || max_found == 0) return 0;
  uint8_t n = 0;
  for (uint8_t addr = I2C_SCAN_FIRST; addr <= I2C_SCAN_LAST && n < max_found; addr++) {
    wire.beginTransmission(addr);
    if (wire.endTransmission() == 0) found[n++] = addr;
  }
  return n;
}

bool i2cPresent(TwoWire &wire, uint8_t addr) {
  wire.beginTransmission(addr);
  return wire.endTransmission() == 0;
}

const char *i2cKnownName(uint8_t addr) {
  if (addr == I2C_ADDR_PN532)    return "PN532";
  if (addr == I2C_ADDR_PN7160)   return "PN7160";
  if (addr == I2C_ADDR_NAU7802)  return "NAU7802";
  if (addr == I2C_ADDR_MAX17048) return "MAX17048";
  if (addr == I2C_ADDR_BQ27Z746) return "BQ27Z746";
  if (addr >= I2C_ADDR_SHT4X_FIRST && addr <= I2C_ADDR_SHT4X_LAST) return "SHT4x";
  return nullptr;
}

static uint8_t formatFound(const uint8_t *found, uint8_t n, char *out, size_t out_len) {
  if (!out || out_len == 0) return n;
  out[0] = '\0';
  if (n == 0) {
    snprintf(out, out_len, "nothing answers");
    return 0;
  }

  size_t used = 0;
  for (uint8_t i = 0; i < n; i++) {
    if (used + 1 >= out_len) break;
    const char *name = i2cKnownName(found[i]);
    const int w = snprintf(out + used, out_len - used, "%s0x%02X%s%s",
                           i ? ", " : "", found[i],
                           name ? " " : "", name ? name : "");
    if (w <= 0) break;
    used += (size_t)w;
    if (used >= out_len) break;   // truncated, snprintf has terminated it
  }
  return n;
}

uint8_t i2cScanFormat(TwoWire &wire, char *out, size_t out_len) {
  uint8_t found[I2C_SCAN_MAX_FOUND];
  const uint8_t n = i2cScan(wire, found, I2C_SCAN_MAX_FOUND);
  return formatFound(found, n, out, out_len);
}

void i2cScanRefresh(TwoWire &wire) {
  scan_found_n = i2cScan(wire, scan_found, I2C_SCAN_MAX_FOUND);
  formatFound(scan_found, scan_found_n, scan_last, sizeof(scan_last));
}

bool i2cScanSaw(uint8_t addr) {
  for (uint8_t i = 0; i < scan_found_n; i++) {
    if (scan_found[i] == addr) return true;
  }
  return false;
}

const char *i2cScanLast() {
  return scan_last;
}

// digitalRead() is unreliable on a pin the I2C driver owns (the core warns
// so), while the pad's input register shows the real level: the driver keeps
// the input on, it has to read SDA and see the clock stretched.
static const char *lineLevel(int8_t pin) {
#ifndef SPOOLMANSCALE_SIM
  return gpio_get_level((gpio_num_t)pin) ? "high" : "low";
#else
  (void)pin;
  return "?";
#endif
}

void i2cLineLevels(int8_t sda_pin, int8_t scl_pin, char *out, size_t out_len) {
  if (!out || out_len == 0) return;
  snprintf(out, out_len, "SDA %s, SCL %s", lineLevel(sda_pin), lineLevel(scl_pin));
}

bool i2cLineHeldLow(int8_t sda_pin, int8_t scl_pin) {
#ifndef SPOOLMANSCALE_SIM
  return gpio_get_level((gpio_num_t)sda_pin) == 0 || gpio_get_level((gpio_num_t)scl_pin) == 0;
#else
  (void)sda_pin;
  (void)scl_pin;
  return false;
#endif
}
