#pragma once

#include <stdint.h>
#include <string.h>

#include "services/climate_day_rules.h"
#include "services/climate_ring.h"

// ============================================================
//  THE DAY BEING COLLECTED, SAVED AGAINST A POWER CUT
//
//  The running day lives in RTC memory, which survives a restart and the
//  standby but not a power cut. A scale switched off every evening would
//  never get a day stored. So the running day is also written to one 4 kB
//  sector, at its first reading, every hour, and a quarter of an hour into
//  every session so short sessions are kept too: 32 byte slots appended
//  one after the other, the newest valid one counts. The sector is erased
//  only when it is full, about every five days, about 70 erases a year.
//
//  After a power cut the newest checkpoint decides: of today, the day goes
//  on from it; of an earlier day, that day is over and gets stored; of a
//  later day (a clock that ran ahead), it is ignored.
//
//  Pure logic like climate_ring.h; tested in test/test_climate_checkpoint.py.
// ============================================================

constexpr uint8_t  CLIMATE_CP_SLOT_BYTES   = 32;
constexpr uint16_t CLIMATE_CP_SLOTS        = CLIMATE_RING_SECTOR_BYTES / CLIMATE_CP_SLOT_BYTES;   // 128
constexpr uint16_t CLIMATE_CP_EVERY_MIN    = 60;
// Readings since boot after which a session saves once more.
constexpr uint16_t CLIMATE_CP_SESSION_MIN  = 15;
constexpr uint8_t  CLIMATE_CP_MAGIC0       = 'C';
constexpr uint8_t  CLIMATE_CP_MAGIC1       = 'P';
constexpr uint8_t  CLIMATE_CP_LAYOUT       = 1;
constexpr uint8_t  CLIMATE_CP_FLOATS       = 5;
// Magic, layout, day, minutes, then the five sums and extremes as floats.
constexpr uint8_t  CLIMATE_CP_LAYOUT_AT    = 2;
constexpr uint8_t  CLIMATE_CP_DAY_AT       = 3;
constexpr uint8_t  CLIMATE_CP_MINUTES_AT   = 5;
constexpr uint8_t  CLIMATE_CP_FLOATS_AT    = 7;
constexpr uint8_t  CLIMATE_CP_CRC_AT       = CLIMATE_CP_SLOT_BYTES - 1;
static_assert(CLIMATE_CP_FLOATS_AT + CLIMATE_CP_FLOATS * sizeof(float) <= CLIMATE_CP_CRC_AT, "a checkpoint fits its slot");

// Saved at the day's first reading, once an hour of readings, and once a
// quarter of an hour into a session (`session` = readings since boot), so a
// scale switched on for less than an hour at a time still keeps its minutes.
inline bool climateCheckpointDue(uint16_t minutes, uint16_t session) {
  if (session == CLIMATE_CP_SESSION_MIN) return true;
  return minutes == 1 || (minutes > 0 && minutes % CLIMATE_CP_EVERY_MIN == 0);
}

inline void climateCheckpointEncode(const ClimateDayAcc &a, uint8_t out[CLIMATE_CP_SLOT_BYTES]) {
  memset(out, 0, CLIMATE_CP_SLOT_BYTES);
  out[0] = CLIMATE_CP_MAGIC0;
  out[1] = CLIMATE_CP_MAGIC1;
  out[CLIMATE_CP_LAYOUT_AT] = CLIMATE_CP_LAYOUT;
  climateDayPut16(out + CLIMATE_CP_DAY_AT, a.day);
  climateDayPut16(out + CLIMATE_CP_MINUTES_AT, a.minutes);
  const float f[CLIMATE_CP_FLOATS] = { a.sum_t, a.sum_rh, a.t_min, a.t_max, a.rh_max };
  memcpy(out + CLIMATE_CP_FLOATS_AT, f, sizeof(f));
  out[CLIMATE_CP_CRC_AT] = climateDayCrc(out, CLIMATE_CP_CRC_AT);
}

// False for an erased slot, a torn one or another layout.
inline bool climateCheckpointDecode(const uint8_t in[CLIMATE_CP_SLOT_BYTES], ClimateDayAcc *a) {
  if (in[0] != CLIMATE_CP_MAGIC0 || in[1] != CLIMATE_CP_MAGIC1) return false;
  if (in[CLIMATE_CP_LAYOUT_AT] != CLIMATE_CP_LAYOUT) return false;
  if (climateDayCrc(in, CLIMATE_CP_CRC_AT) != in[CLIMATE_CP_CRC_AT]) return false;
  float f[CLIMATE_CP_FLOATS];
  memcpy(f, in + CLIMATE_CP_FLOATS_AT, sizeof(f));
  a->day = climateDayGet16(in + CLIMATE_CP_DAY_AT);
  a->minutes = climateDayGet16(in + CLIMATE_CP_MINUTES_AT);
  a->sum_t = f[0];
  a->sum_rh = f[1];
  a->t_min = f[2];
  a->t_max = f[3];
  a->rh_max = f[4];
  return a->minutes > 0;
}

struct ClimateCheckpoint {
  ClimateRingFlash flash;   // offsets relative to the sector's first byte
  bool scanned;
  uint16_t next;            // the slot the next checkpoint goes into
  bool has_last;
  ClimateDayAcc last;       // the newest valid checkpoint
};

inline void climateCheckpointInit(ClimateCheckpoint *c, const ClimateRingFlash &flash) {
  memset(c, 0, sizeof(*c));
  c->flash = flash;
}

// Finds the newest checkpoint and where the next one goes: after the last
// slot written, valid or torn. False on a flash error; tried again later.
inline bool climateCheckpointScan(ClimateCheckpoint *c) {
  if (c->scanned) return true;
  constexpr uint16_t CHUNK = 16;
  uint8_t buf[CHUNK * CLIMATE_CP_SLOT_BYTES];
  c->next = 0;
  c->has_last = false;
  for (uint16_t first = 0; first < CLIMATE_CP_SLOTS; first += CHUNK) {
    if (!c->flash.read(c->flash.ctx, first * CLIMATE_CP_SLOT_BYTES, buf, sizeof(buf))) return false;
    for (uint16_t i = 0; i < CHUNK; i++) {
      const uint8_t *slot = buf + i * CLIMATE_CP_SLOT_BYTES;
      ClimateDayAcc a;
      if (!climateRingSlotErased(slot)) c->next = first + i + 1;
      if (!climateCheckpointDecode(slot, &a)) continue;
      c->last = a;
      c->has_last = true;
    }
  }
  // A torn slot after the newest valid one decodes as nothing, so last stays
  // the newest valid; slots are written in order.
  c->scanned = true;
  return true;
}

// Writes the running day behind the last checkpoint, erasing the sector
// first when it is full, or when it holds bytes but no checkpoint - whatever
// the area held before. A failed write uses up its slot; a failed erase
// leaves the state to be read again.
inline bool climateCheckpointSave(ClimateCheckpoint *c, const ClimateDayAcc &a) {
  if (!climateCheckpointScan(c)) return false;
  if (c->next >= CLIMATE_CP_SLOTS || (!c->has_last && c->next > 0)) {
    if (!c->flash.erase(c->flash.ctx, 0, CLIMATE_RING_SECTOR_BYTES)) {
      c->scanned = false;
      return false;
    }
    c->next = 0;
    c->has_last = false;   // the sector holds nothing now, until the write stands
  }
  uint8_t b[CLIMATE_CP_SLOT_BYTES];
  climateCheckpointEncode(a, b);
  const uint32_t at = (uint32_t)c->next * CLIMATE_CP_SLOT_BYTES;
  c->next++;
  if (!c->flash.write(c->flash.ctx, at, b, sizeof(b))) return false;
  c->last = a;
  c->has_last = true;
  return true;
}

enum ClimateRestore : uint8_t {
  CLIMATE_RESTORE_NONE,     // nothing usable: start today afresh
  CLIMATE_RESTORE_RESUME,   // the checkpoint is today's: go on from it
  CLIMATE_RESTORE_CLOSE,    // an earlier day: it is over, store it
};

inline ClimateRestore climateCheckpointRestore(const ClimateCheckpoint &c, uint16_t today) {
  if (!c.has_last || c.last.minutes == 0) return CLIMATE_RESTORE_NONE;
  if (c.last.day == today) return CLIMATE_RESTORE_RESUME;
  if (c.last.day < today) return CLIMATE_RESTORE_CLOSE;
  return CLIMATE_RESTORE_NONE;
}
