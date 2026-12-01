#pragma once

#include <stdint.h>
#include <string.h>

// ============================================================
//  ONE RECORD PER DAY OF ROOM CLIMATE
//
//  What the drying evaluation will read later: for every calendar day the
//  mean, lowest and highest temperature, the mean and highest humidity, and
//  how many minutes were actually measured, so a day the scale slept through
//  half of reads as half a day. Sixteen bytes, written once per day into a
//  ring in the data partition (climate_days.cpp); erased flash reads 0xFF,
//  which no stored day carries.
// ============================================================

constexpr uint8_t  CLIMATE_DAY_REC_BYTES = 16;
constexpr uint8_t  CLIMATE_DAY_VERSION   = 1;
constexpr uint16_t CLIMATE_DAY_EMPTY     = 0xFFFF;
constexpr float    CLIMATE_DAY_CENTI     = 100.0f;
constexpr uint8_t  CLIMATE_DAY_FIELDS    = 7;                          // 16 bit each
constexpr uint8_t  CLIMATE_DAY_VER_AT    = 2 * CLIMATE_DAY_FIELDS;     // byte 14
constexpr uint8_t  CLIMATE_DAY_CRC_AT    = CLIMATE_DAY_REC_BYTES - 1;  // byte 15
// CRC-8 as the SHT4x uses it (polynomial 0x31, start 0xFF).
constexpr uint8_t  CLIMATE_DAY_CRC_INIT  = 0xFF;
constexpr uint8_t  CLIMATE_DAY_CRC_POLY  = 0x31;
constexpr uint8_t  CLIMATE_DAY_CRC_TOP   = 0x80;

struct ClimateDayRec {
  uint16_t day;          // days since 1970-01-01, local calendar
  uint16_t minutes;      // minutes with a reading
  int16_t  t_mean_c;     // all in 1/100 units
  int16_t  t_min_c;
  int16_t  t_max_c;
  uint16_t rh_mean;
  uint16_t rh_max;
};

// Days since 1970-01-01 for a calendar date (year, month 1-12, day 1-31).
// The civil-from-days algorithm of Howard Hinnant, valid far beyond 2100.
inline uint16_t climateDayIndex(int y, int m, int d) {
  y -= m <= 2;
  const int era = (y >= 0 ? y : y - 399) / 400;
  const int yoe = y - era * 400;
  const int doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1;
  const int doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
  return (uint16_t)(era * 146097 + doe - 719468);
}

inline uint8_t climateDayCrc(const uint8_t *p, uint8_t n) {
  uint8_t crc = CLIMATE_DAY_CRC_INIT;
  for (uint8_t i = 0; i < n; i++) {
    crc ^= p[i];
    for (int bit = 0; bit < 8; bit++) {
      crc = (crc & CLIMATE_DAY_CRC_TOP) ? (uint8_t)((crc << 1) ^ CLIMATE_DAY_CRC_POLY) : (uint8_t)(crc << 1);
    }
  }
  return crc;
}

inline void climateDayPut16(uint8_t *p, uint16_t v) {
  p[0] = (uint8_t)(v & 0xFF);
  p[1] = (uint8_t)(v >> 8);
}

inline uint16_t climateDayGet16(const uint8_t *p) {
  return (uint16_t)(p[0] | (p[1] << 8));
}

// Seven fields, then the layout version and a CRC over the fifteen bytes
// before it.
inline void climateDayEncode(const ClimateDayRec &r, uint8_t out[CLIMATE_DAY_REC_BYTES]) {
  const uint16_t f[CLIMATE_DAY_FIELDS] = { r.day, r.minutes, (uint16_t)r.t_mean_c, (uint16_t)r.t_min_c,
                          (uint16_t)r.t_max_c, r.rh_mean, r.rh_max };
  for (int i = 0; i < CLIMATE_DAY_FIELDS; i++) climateDayPut16(out + 2 * i, f[i]);
  out[CLIMATE_DAY_VER_AT] = CLIMATE_DAY_VERSION;
  out[CLIMATE_DAY_CRC_AT] = climateDayCrc(out, CLIMATE_DAY_CRC_AT);
}

// False for an erased slot, a broken CRC or another layout.
inline bool climateDayDecode(const uint8_t in[CLIMATE_DAY_REC_BYTES], ClimateDayRec *r) {
  if (climateDayGet16(in) == CLIMATE_DAY_EMPTY) return false;
  if (in[CLIMATE_DAY_VER_AT] != CLIMATE_DAY_VERSION) return false;
  if (climateDayCrc(in, CLIMATE_DAY_CRC_AT) != in[CLIMATE_DAY_CRC_AT]) return false;
  r->day      = climateDayGet16(in);
  r->minutes  = climateDayGet16(in + 2);
  r->t_mean_c = (int16_t)climateDayGet16(in + 4);
  r->t_min_c  = (int16_t)climateDayGet16(in + 6);
  r->t_max_c  = (int16_t)climateDayGet16(in + 8);
  r->rh_mean  = climateDayGet16(in + 10);
  r->rh_max   = climateDayGet16(in + 12);
  return true;
}

// The day being collected. Every reading is one minute.
struct ClimateDayAcc {
  uint16_t day;
  uint16_t minutes;
  float sum_t, sum_rh;
  float t_min, t_max, rh_max;
};

inline void climateDayStart(ClimateDayAcc *a, uint16_t day) {
  memset(a, 0, sizeof(*a));
  a->day = day;
}

inline void climateDayAdd(ClimateDayAcc *a, float temp_c, float rh_pct) {
  if (a->minutes == 0 || temp_c < a->t_min) a->t_min = temp_c;
  if (a->minutes == 0 || temp_c > a->t_max) a->t_max = temp_c;
  if (a->minutes == 0 || rh_pct > a->rh_max) a->rh_max = rh_pct;
  a->sum_t += temp_c;
  a->sum_rh += rh_pct;
  a->minutes++;
}

inline int16_t climateDayCentiT(float v) {
  return (int16_t)(v * CLIMATE_DAY_CENTI + (v >= 0 ? 0.5f : -0.5f));
}

inline uint16_t climateDayCentiRh(float v) {
  return (uint16_t)(v * CLIMATE_DAY_CENTI + 0.5f);
}

// The finished day. Only called with at least one minute in it.
inline ClimateDayRec climateDayClose(const ClimateDayAcc &a) {
  ClimateDayRec r;
  r.day = a.day;
  r.minutes = a.minutes;
  r.t_mean_c = climateDayCentiT(a.sum_t / a.minutes);
  r.t_min_c = climateDayCentiT(a.t_min);
  r.t_max_c = climateDayCentiT(a.t_max);
  r.rh_mean = climateDayCentiRh(a.sum_rh / a.minutes);
  r.rh_max = climateDayCentiRh(a.rh_max);
  return r;
}
