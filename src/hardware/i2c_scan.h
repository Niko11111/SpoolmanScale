#pragma once

#include <Wire.h>
#include <stddef.h>
#include <stdint.h>

// Who actually answers on a bus.
//
// Both external chips report "not found" the same way whether they are broken,
// unpowered, wired to the wrong pin or not there at all, and from a serial log
// that question used to be unanswerable. It is worse than it looks: a failed
// register read comes back as all ones through Adafruit_BusIO, so an absent
// chip reads like a present one talking nonsense. A plain address probe cannot
// be fooled that way - it either gets an ACK or it does not.

// How many addresses a scan will report. Well past the two this device has.
#define I2C_SCAN_MAX_FOUND  16
// Enough for every address a scan can report, with its name.
#define I2C_SCAN_LINE_LEN  160

// Probes the 7 bit range and writes the addresses that acknowledge into
// found[]. Returns how many were written, never more than max_found.
uint8_t i2cScan(TwoWire &wire, uint8_t *found, uint8_t max_found);

// Does one specific address acknowledge? The single-address form of the scan
// above, for the times a caller already knows who it is looking for and only
// wants to know whether that chip is on the bus right now. Cheap enough to ask
// every couple of seconds, which a full sweep is not.
bool i2cPresent(TwoWire &wire, uint8_t addr);

// The chip this project expects at an address, or nullptr for anything else.
const char *i2cKnownName(uint8_t addr);

// One line for a log or a status page: "0x24 PN532, 0x2A NAU7802", or
// "nothing answers" on a silent bus. Returns how many devices were found.
uint8_t i2cScanFormat(TwoWire &wire, char *out, size_t out_len);

// The last scan, remembered so a status page can show it without probing 112
// addresses every time it is polled - that is around 10 ms of bus time the NFC
// reader and the ADC would have to wait for.
void i2cScanRefresh(TwoWire &wire);
const char *i2cScanLast();
// Whether that address answered in the last i2cScanRefresh(). No bus traffic:
// lets the reader choice at boot rest on the scan that already ran.
bool i2cScanSaw(uint8_t addr);

// Enough for "SDA high, SCL high".
#define I2C_LINE_LEVELS_LEN  24

// The level both lines sit at right now, as "SDA high, SCL low", for a log
// line after a chip stopped answering: SDA held low with SCL free is a chip
// stuck mid-byte, both high with no answer a chip that is mute or gone. Reads
// the pads only, no bus traffic.
void i2cLineLevels(int8_t sda_pin, int8_t scl_pin, char *out, size_t out_len);

// Whether either line sits low right now. Between transfers both idle high,
// so a low line outside a transfer is a bus some chip is holding. Always false
// in the simulator, which has no pads.
bool i2cLineHeldLow(int8_t sda_pin, int8_t scl_pin);
