#pragma once

#include <stdint.h>

// ============================================================
//  SHT4x FRAMES: CHECKSUM AND UNITS
//
//  Every SHT40, SHT41 and SHT45 answers in the same format: two 16 bit words,
//  each followed by a CRC-8 byte, six bytes in all. A measurement carries
//  temperature then humidity, the serial number command carries the upper
//  and lower half of a 32 bit number. The checksum is what tells a real
//  answer from a bus that returned all ones or all zeros: neither of those
//  carries a valid CRC, so a missing or hung sensor can never pass as a
//  reading. Formulas and constants from the Sensirion SHT4x datasheet.
// ============================================================

constexpr uint8_t SHT4X_CMD_MEASURE_HIGH = 0xFD;   // high repeatability, max 8.3 ms
constexpr uint8_t SHT4X_CMD_READ_SERIAL  = 0x89;
constexpr uint8_t SHT4X_FRAME_LEN        = 6;
constexpr uint8_t SHT4X_WORD_LEN         = 3;      // two data bytes, one CRC

constexpr uint8_t SHT4X_CRC_POLY = 0x31;
constexpr uint8_t SHT4X_CRC_INIT = 0xFF;
constexpr uint8_t SHT4X_CRC_TOP_BIT = 0x80;

constexpr float SHT4X_RAW_FULL_SCALE   = 65535.0f;
constexpr float SHT4X_TEMP_OFFSET_C    = -45.0f;
constexpr float SHT4X_TEMP_SPAN_C      = 175.0f;
constexpr float SHT4X_RH_OFFSET_PCT    = -6.0f;
constexpr float SHT4X_RH_SPAN_PCT      = 125.0f;
constexpr float SHT4X_RH_MIN_PCT       = 0.0f;
constexpr float SHT4X_RH_MAX_PCT       = 100.0f;

// The room a scale stands in. A reading outside this band passed its
// checksum but is not a storage climate anyone has: a sensor sitting on a
// hot part, or one with a broken element. It is dropped, not shown.
constexpr float SHT4X_PLAUSIBLE_MIN_C = -20.0f;
constexpr float SHT4X_PLAUSIBLE_MAX_C = 70.0f;

struct Sht4xSample {
  float temp_c;
  float rh_pct;
};

inline uint8_t sht4xCrc(uint8_t hi, uint8_t lo) {
  uint8_t crc = SHT4X_CRC_INIT;
  const uint8_t bytes[2] = { hi, lo };
  for (uint8_t b : bytes) {
    crc ^= b;
    for (int bit = 0; bit < 8; bit++) {
      crc = (crc & SHT4X_CRC_TOP_BIT) ? (uint8_t)((crc << 1) ^ SHT4X_CRC_POLY)
                                      : (uint8_t)(crc << 1);
    }
  }
  return crc;
}

// One word of a frame: p[0] high byte, p[1] low byte, p[2] its CRC.
inline bool sht4xWord(const uint8_t *p, uint16_t *out) {
  if (sht4xCrc(p[0], p[1]) != p[2]) return false;
  *out = (uint16_t)((p[0] << 8) | p[1]);
  return true;
}

inline float sht4xTempC(uint16_t raw) {
  return SHT4X_TEMP_OFFSET_C + SHT4X_TEMP_SPAN_C * (float)raw / SHT4X_RAW_FULL_SCALE;
}

// The formula reaches -6 % and 119 % at the ends of the raw range; the
// datasheet says to crop to the physical range.
inline float sht4xHumidityPct(uint16_t raw) {
  const float rh = SHT4X_RH_OFFSET_PCT + SHT4X_RH_SPAN_PCT * (float)raw / SHT4X_RAW_FULL_SCALE;
  if (rh < SHT4X_RH_MIN_PCT) return SHT4X_RH_MIN_PCT;
  if (rh > SHT4X_RH_MAX_PCT) return SHT4X_RH_MAX_PCT;
  return rh;
}

// A measurement frame. False for a broken checksum or an implausible room.
inline bool sht4xDecodeMeasurement(const uint8_t frame[SHT4X_FRAME_LEN], Sht4xSample *out) {
  uint16_t t_raw = 0;
  uint16_t rh_raw = 0;
  if (!sht4xWord(frame, &t_raw) || !sht4xWord(frame + SHT4X_WORD_LEN, &rh_raw)) return false;
  const float t = sht4xTempC(t_raw);
  if (t < SHT4X_PLAUSIBLE_MIN_C || t > SHT4X_PLAUSIBLE_MAX_C) return false;
  out->temp_c = t;
  out->rh_pct = sht4xHumidityPct(rh_raw);
  return true;
}

// The answer to SHT4X_CMD_READ_SERIAL: upper word first.
inline bool sht4xDecodeSerial(const uint8_t frame[SHT4X_FRAME_LEN], uint32_t *out) {
  uint16_t hi = 0;
  uint16_t lo = 0;
  if (!sht4xWord(frame, &hi) || !sht4xWord(frame + SHT4X_WORD_LEN, &lo)) return false;
  *out = ((uint32_t)hi << 16) | lo;
  return true;
}
