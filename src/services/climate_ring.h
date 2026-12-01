#pragma once

#include <stdint.h>
#include <string.h>

#include "services/climate_day_rules.h"

// ============================================================
//  THE DAY RING ON RAW FLASH
//
//  Four 4 kB sectors. The first slot of a sector is its header: a magic, the
//  layout and a sequence number that grows with every sector opened; the 255
//  slots behind it take one day each. A sector without a valid header is not
//  part of the ring, whatever it holds, and is erased only when the ring
//  opens it. That is the one place anything is erased, so a slot once written
//  is never touched again until its whole sector comes round, 255 days later.
//
//  Robust against:
//  - power lost while writing a day: the slot stays unreadable and is never
//    written again, the next day goes behind it;
//  - power lost while erasing or opening a sector: the sector has no valid
//    header and the next day opens it again;
//  - whatever the area held before: without our header it is never read;
//  - a clock that was wrong: days are kept in the order they were written,
//    a wrong date never blocks the ring; reading sorts them by date and a
//    date written twice keeps the record with more minutes measured;
//  - a flash error: whatever failed is read from the flash again before
//    anything is decided on it, never trusted from memory.
//
//  Pure logic: the flash comes in as three functions, so the host test runs
//  it against a simulated flash (test/test_climate_ring.py).
// ============================================================

constexpr uint32_t CLIMATE_RING_SECTOR_BYTES = 4096;
constexpr uint8_t  CLIMATE_RING_SECTORS      = 4;
constexpr uint32_t CLIMATE_RING_BYTES        = CLIMATE_RING_SECTORS * CLIMATE_RING_SECTOR_BYTES;
constexpr uint16_t CLIMATE_RING_SLOTS        = CLIMATE_RING_SECTOR_BYTES / CLIMATE_DAY_REC_BYTES;   // 256
constexpr uint16_t CLIMATE_RING_FIRST_DAY_SLOT = 1;                                               // 0 is the header
constexpr uint16_t CLIMATE_RING_DAYS_PER_SECTOR = CLIMATE_RING_SLOTS - CLIMATE_RING_FIRST_DAY_SLOT;  // 255
constexpr uint16_t CLIMATE_RING_CAPACITY     = CLIMATE_RING_SECTORS * CLIMATE_RING_DAYS_PER_SECTOR;  // 1020
// Slots read per flash access: 512 bytes on the stack.
constexpr uint16_t CLIMATE_RING_READ_CHUNK   = 32;
constexpr uint8_t  CLIMATE_RING_ERASED_BYTE  = 0xFF;

// Header: "CLDR", the layout, the sequence number, zeros, CRC-8 over the rest.
constexpr uint8_t  CLIMATE_RING_MAGIC[4]     = { 'C', 'L', 'D', 'R' };
constexpr uint8_t  CLIMATE_RING_LAYOUT       = 2;
constexpr uint8_t  CLIMATE_RING_LAYOUT_AT    = 4;
constexpr uint8_t  CLIMATE_RING_SEQ_AT       = 5;
constexpr uint8_t  CLIMATE_RING_NO_SECTOR    = 0xFF;
constexpr uint8_t  CLIMATE_RING_HEADER_READS = 2;

static_assert(CLIMATE_RING_SLOTS % CLIMATE_RING_READ_CHUNK == 0, "a sector is whole chunks");

struct ClimateRingFlash {
  void *ctx;
  // Offsets are relative to the ring's first byte. Each returns false on a
  // flash error.
  bool (*read)(void *ctx, uint32_t offset, uint8_t *buf, uint32_t len);
  bool (*write)(void *ctx, uint32_t offset, const uint8_t *buf, uint32_t len);
  bool (*erase)(void *ctx, uint32_t offset, uint32_t len);
};

struct ClimateRing {
  ClimateRingFlash flash;
  bool scanned;
  bool valid[CLIMATE_RING_SECTORS];
  uint32_t seq[CLIMATE_RING_SECTORS];
  uint8_t head;      // the sector being filled, CLIMATE_RING_NO_SECTOR before the first
  uint16_t next;     // the slot in it the next day goes into; CLIMATE_RING_SLOTS when full
};

inline void climateRingInit(ClimateRing *r, const ClimateRingFlash &flash) {
  memset(r, 0, sizeof(*r));
  r->flash = flash;
  r->head = CLIMATE_RING_NO_SECTOR;
}

inline uint32_t climateRingSlotOffset(uint8_t sector, uint16_t slot) {
  return sector * CLIMATE_RING_SECTOR_BYTES + (uint32_t)slot * CLIMATE_DAY_REC_BYTES;
}

inline void climateRingHeaderEncode(uint32_t seq, uint8_t out[CLIMATE_DAY_REC_BYTES]) {
  memset(out, 0, CLIMATE_DAY_REC_BYTES);
  memcpy(out, CLIMATE_RING_MAGIC, sizeof(CLIMATE_RING_MAGIC));
  out[CLIMATE_RING_LAYOUT_AT] = CLIMATE_RING_LAYOUT;
  climateDayPut16(out + CLIMATE_RING_SEQ_AT, (uint16_t)(seq & 0xFFFF));
  climateDayPut16(out + CLIMATE_RING_SEQ_AT + 2, (uint16_t)(seq >> 16));
  out[CLIMATE_DAY_CRC_AT] = climateDayCrc(out, CLIMATE_DAY_CRC_AT);
}

// False for anything but a header of this layout.
inline bool climateRingHeaderDecode(const uint8_t in[CLIMATE_DAY_REC_BYTES], uint32_t *seq) {
  if (memcmp(in, CLIMATE_RING_MAGIC, sizeof(CLIMATE_RING_MAGIC)) != 0) return false;
  if (in[CLIMATE_RING_LAYOUT_AT] != CLIMATE_RING_LAYOUT) return false;
  if (climateDayCrc(in, CLIMATE_DAY_CRC_AT) != in[CLIMATE_DAY_CRC_AT]) return false;
  *seq = climateDayGet16(in + CLIMATE_RING_SEQ_AT) | ((uint32_t)climateDayGet16(in + CLIMATE_RING_SEQ_AT + 2) << 16);
  return true;
}

inline bool climateRingSlotErased(const uint8_t *slot) {
  for (uint8_t i = 0; i < CLIMATE_DAY_REC_BYTES; i++) {
    if (slot[i] != CLIMATE_RING_ERASED_BYTE) return false;
  }
  return true;
}

// The slot after the last one written in the head sector. Written means not
// erased: a day, or the remains of one cut off by a power loss.
inline bool climateRingFindNext(ClimateRing *r) {
  uint8_t buf[CLIMATE_RING_READ_CHUNK * CLIMATE_DAY_REC_BYTES];
  r->next = CLIMATE_RING_FIRST_DAY_SLOT;
  for (uint16_t first = 0; first < CLIMATE_RING_SLOTS; first += CLIMATE_RING_READ_CHUNK) {
    if (!r->flash.read(r->flash.ctx, climateRingSlotOffset(r->head, first), buf, sizeof(buf))) return false;
    for (uint16_t i = 0; i < CLIMATE_RING_READ_CHUNK; i++) {
      const uint16_t slot = first + i;
      if (slot >= CLIMATE_RING_FIRST_DAY_SLOT && !climateRingSlotErased(buf + i * CLIMATE_DAY_REC_BYTES)) {
        r->next = slot + 1;
      }
    }
  }
  return true;
}

// Reads the four headers and finds where the next day goes. Done once; false
// on a flash error, and then tried again by the next call that needs it.
// One sector's header. A header that does not decode is read a second time:
// taking the head sector for empty would have the next day erase it.
inline bool climateRingReadHeader(ClimateRing *r, uint8_t s) {
  uint8_t h[CLIMATE_DAY_REC_BYTES];
  for (uint8_t attempt = 0; attempt < CLIMATE_RING_HEADER_READS; attempt++) {
    if (!r->flash.read(r->flash.ctx, climateRingSlotOffset(s, 0), h, sizeof(h))) return false;
    r->valid[s] = climateRingHeaderDecode(h, &r->seq[s]);
    if (r->valid[s]) return true;
  }
  return true;
}

inline bool climateRingScan(ClimateRing *r) {
  if (r->scanned) return true;
  uint8_t head = CLIMATE_RING_NO_SECTOR;
  for (uint8_t s = 0; s < CLIMATE_RING_SECTORS; s++) {
    if (!climateRingReadHeader(r, s)) return false;
    if (r->valid[s] && (head == CLIMATE_RING_NO_SECTOR || r->seq[s] > r->seq[head])) head = s;
  }
  r->head = head;
  if (head != CLIMATE_RING_NO_SECTOR && !climateRingFindNext(r)) return false;
  r->scanned = true;
  return true;
}

// Erases the sector after the head and writes its header. The oldest days go
// with it once the ring has come round.
// Erases sector s and writes its header, read back to be sure: a header that
// does not stand would leave the sector out at the next boot.
inline bool climateRingFormat(ClimateRing *r, uint8_t s, uint32_t seq) {
  if (!r->flash.erase(r->flash.ctx, climateRingSlotOffset(s, 0), CLIMATE_RING_SECTOR_BYTES)) return false;
  uint8_t h[CLIMATE_DAY_REC_BYTES], back[CLIMATE_DAY_REC_BYTES];
  climateRingHeaderEncode(seq, h);
  if (!r->flash.write(r->flash.ctx, climateRingSlotOffset(s, 0), h, sizeof(h))) return false;
  if (!r->flash.read(r->flash.ctx, climateRingSlotOffset(s, 0), back, sizeof(back))) return false;
  return memcmp(h, back, sizeof(h)) == 0;
}

inline bool climateRingOpenSector(ClimateRing *r) {
  const bool first = r->head == CLIMATE_RING_NO_SECTOR;
  const uint8_t s = first ? 0 : (uint8_t)((r->head + 1) % CLIMATE_RING_SECTORS);
  const uint32_t seq = first ? 1 : r->seq[r->head] + 1;
  if (!climateRingFormat(r, s, seq)) {
    // What the flash holds now is unknown, maybe still the old sector whole:
    // the next call reads it again instead of guessing.
    r->scanned = false;
    return false;
  }
  r->valid[s] = true;
  r->seq[s] = seq;
  r->head = s;
  r->next = CLIMATE_RING_FIRST_DAY_SLOT;
  return true;
}

// Writes one day behind the last. A failed write still uses up its slot: it
// may hold part of the day, and flash is never written twice.
inline bool climateRingAppend(ClimateRing *r, const ClimateDayRec &day) {
  if (!climateRingScan(r)) return false;
  if (r->head == CLIMATE_RING_NO_SECTOR || r->next >= CLIMATE_RING_SLOTS) {
    if (!climateRingOpenSector(r)) return false;
  }
  uint8_t b[CLIMATE_DAY_REC_BYTES];
  climateDayEncode(day, b);
  const uint32_t at = climateRingSlotOffset(r->head, r->next);
  r->next++;
  return r->flash.write(r->flash.ctx, at, b, sizeof(b));
}

// Oldest date first. A date written twice, after the clock went back across
// midnight, keeps the record with more minutes measured, the later one when
// they are even. Insertion sort: the ring hands the days over almost in order.
inline uint16_t climateRingSortDays(ClimateDayRec *d, uint16_t n) {
  for (uint16_t i = 1; i < n; i++) {
    const ClimateDayRec x = d[i];
    uint16_t j = i;
    while (j > 0 && d[j - 1].day > x.day) { d[j] = d[j - 1]; j--; }
    d[j] = x;
  }
  uint16_t kept = 0;
  for (uint16_t i = 0; i < n; i++) {
    if (kept && d[kept - 1].day == d[i].day) {
      if (d[i].minutes >= d[kept - 1].minutes) d[kept - 1] = d[i];
    }
    else d[kept++] = d[i];
  }
  return kept;
}

// The valid sectors, oldest first.
inline uint8_t climateRingSectorOrder(const ClimateRing *r, uint8_t order[CLIMATE_RING_SECTORS]) {
  uint8_t n = 0;
  for (uint8_t s = 0; s < CLIMATE_RING_SECTORS; s++) {
    if (!r->valid[s]) continue;
    uint8_t j = n++;
    while (j > 0 && r->seq[order[j - 1]] > r->seq[s]) { order[j] = order[j - 1]; j--; }
    order[j] = s;
  }
  return n;
}

// The days of one sector in slot order, appended to out[n...]. A chunk that
// cannot be read is left out and clears *complete; the rest still comes.
inline uint16_t climateRingReadSector(ClimateRing *r, uint8_t sector, ClimateDayRec *out, uint16_t n,
                                      bool *complete) {
  uint8_t buf[CLIMATE_RING_READ_CHUNK * CLIMATE_DAY_REC_BYTES];
  for (uint16_t first = 0; first < CLIMATE_RING_SLOTS; first += CLIMATE_RING_READ_CHUNK) {
    if (!r->flash.read(r->flash.ctx, climateRingSlotOffset(sector, first), buf, sizeof(buf))) {
      *complete = false;
      continue;
    }
    for (uint16_t i = 0; i < CLIMATE_RING_READ_CHUNK; i++) {
      if (first + i < CLIMATE_RING_FIRST_DAY_SLOT || n >= CLIMATE_RING_CAPACITY) continue;
      if (climateDayDecode(buf + i * CLIMATE_DAY_REC_BYTES, &out[n])) n++;
    }
  }
  return n;
}

// Every kept day into `out`, which holds CLIMATE_RING_CAPACITY, sorted by
// date. *complete is false when part of the flash could not be read, so the
// caller does not take a short list for the whole.
inline uint16_t climateRingRead(ClimateRing *r, ClimateDayRec *out, bool *complete) {
  *complete = climateRingScan(r);
  if (!*complete) return 0;
  uint8_t order[CLIMATE_RING_SECTORS];
  const uint8_t sectors = climateRingSectorOrder(r, order);
  uint16_t n = 0;
  for (uint8_t k = 0; k < sectors; k++) n = climateRingReadSector(r, order[k], out, n, complete);
  return climateRingSortDays(out, n);
}
