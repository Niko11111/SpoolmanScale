#pragma once

#include <stdint.h>

// ============================================================
//  ROOM CLIMATE: SMOOTHING AND THE 24 HOUR HISTORY
//
//  The sensor itself barely jitters (about 0.1 %RH), but the air around a
//  scale does: a door, a draught, someone leaning over it. The shown value
//  is a running average with a time constant of about five minutes at one
//  reading a minute, so it follows the room and not the last breath.
//
//  The history keeps 24 hours in ten minute slots, each the plain mean of
//  the readings that fell into it. A slot with no reading (sensor unplugged,
//  bus trouble) stays empty rather than being bridged, so a gap shows as a
//  gap. Time runs on millis(), not the wall clock: the history has to work
//  before NTP and on a scale that never gets it.
// ============================================================

// Weight of a new reading in the running average. At one reading a minute,
// 0.2 settles 63 % of a step in about five readings.
constexpr float CLIMATE_SMOOTHING = 0.2f;

constexpr uint32_t CLIMATE_SLOT_MS = 10UL * 60UL * 1000UL;
constexpr uint16_t CLIMATE_SLOTS = 144;              // 24 h of 10 min slots
constexpr uint16_t CLIMATE_RH_EMPTY = 0xFFFF;        // marks a slot with no reading
constexpr float CLIMATE_CENTI = 100.0f;              // slots store 1/100 units
// The readings of the open slot, kept one by one so a curve can show the
// last minutes at their own time: with only the slot mean, a freshly started
// scale showed one dot that did not move for ten minutes. Ten readings fit a
// slot at one a minute; a few spare cover a late loop pass.
constexpr uint8_t CLIMATE_RECENT_MAX = 16;

struct ClimateSmooth {
  bool ready;
  float temp_c;
  float rh_pct;
};

inline void climateSmoothReset(ClimateSmooth *s) {
  s->ready = false;
  s->temp_c = 0;
  s->rh_pct = 0;
}

// The first reading is taken as it is, every later one pulls the average.
inline void climateSmoothAdd(ClimateSmooth *s, float temp_c, float rh_pct) {
  if (!s->ready) {
    s->ready = true;
    s->temp_c = temp_c;
    s->rh_pct = rh_pct;
    return;
  }
  s->temp_c += (temp_c - s->temp_c) * CLIMATE_SMOOTHING;
  s->rh_pct += (rh_pct - s->rh_pct) * CLIMATE_SMOOTHING;
}

struct ClimateSlot {
  int16_t temp_centi;
  uint16_t rh_centi;       // CLIMATE_RH_EMPTY: no reading in this slot
};

// slot[] is a ring: `count` closed slots end just before `next`. The slot
// still collecting readings is kept as sums beside it.
struct ClimateHistory {
  ClimateSlot slot[CLIMATE_SLOTS];
  uint16_t next;
  uint16_t count;
  bool open;
  uint32_t open_ms;
  float sum_t;
  float sum_rh;
  uint16_t n;
  ClimateSlot recent[CLIMATE_RECENT_MAX];
  uint32_t recent_ms[CLIMATE_RECENT_MAX];
  uint8_t recent_n;
};

inline void climateHistoryReset(ClimateHistory *h) {
  h->next = 0;
  h->count = 0;
  h->open = false;
  h->open_ms = 0;
  h->sum_t = 0;
  h->sum_rh = 0;
  h->n = 0;
  h->recent_n = 0;
}

inline void climateHistoryPush(ClimateHistory *h, ClimateSlot s) {
  h->slot[h->next] = s;
  h->next = (uint16_t)((h->next + 1) % CLIMATE_SLOTS);
  if (h->count < CLIMATE_SLOTS) h->count++;
}

inline ClimateSlot climateSlotMean(float sum_t, float sum_rh, uint16_t n) {
  if (n == 0) return ClimateSlot{ 0, CLIMATE_RH_EMPTY };
  return ClimateSlot{ (int16_t)(sum_t / n * CLIMATE_CENTI + (sum_t >= 0 ? 0.5f : -0.5f)),
                      (uint16_t)(sum_rh / n * CLIMATE_CENTI + 0.5f) };
}

// Closes the open slot and every slot that passed without a reading, so the
// next reading lands in the slot its time belongs to.
inline void climateHistoryCatchUp(ClimateHistory *h, uint32_t now_ms) {
  const uint32_t passed = (uint32_t)(now_ms - h->open_ms) / CLIMATE_SLOT_MS;
  if (passed == 0) return;
  climateHistoryPush(h, climateSlotMean(h->sum_t, h->sum_rh, h->n));
  const uint32_t empty = passed - 1;
  const uint32_t fill = empty < CLIMATE_SLOTS ? empty : CLIMATE_SLOTS;
  for (uint32_t i = 0; i < fill; i++) climateHistoryPush(h, ClimateSlot{ 0, CLIMATE_RH_EMPTY });
  h->open_ms += passed * CLIMATE_SLOT_MS;
  h->sum_t = 0;
  h->sum_rh = 0;
  h->n = 0;
  h->recent_n = 0;
}

inline void climateHistoryAdd(ClimateHistory *h, float temp_c, float rh_pct, uint32_t now_ms) {
  if (!h->open) {
    h->open = true;
    h->open_ms = now_ms;
  } else {
    climateHistoryCatchUp(h, now_ms);
  }
  h->sum_t += temp_c;
  h->sum_rh += rh_pct;
  h->n++;
  if (h->recent_n < CLIMATE_RECENT_MAX) {
    h->recent[h->recent_n] = climateSlotMean(temp_c, rh_pct, 1);
    h->recent_ms[h->recent_n] = now_ms;
    h->recent_n++;
  }
}

// Reading `idx` of the open slot, oldest first, with its millis().
inline bool climateHistoryRecentAt(const ClimateHistory *h, uint8_t idx,
                                   float *temp_c, float *rh_pct, uint32_t *at_ms) {
  if (idx >= h->recent_n) return false;
  *temp_c = h->recent[idx].temp_centi / CLIMATE_CENTI;
  *rh_pct = h->recent[idx].rh_centi / CLIMATE_CENTI;
  *at_ms = h->recent_ms[idx];
  return true;
}

// Closed slots plus the open one when it holds a reading.
inline uint16_t climateHistorySize(const ClimateHistory *h) {
  return (uint16_t)(h->count + (h->open && h->n ? 1 : 0));
}

// Slot `idx`, 0 the oldest; the open slot comes last, as its mean so far.
// False for an empty slot or an index past the end.
inline bool climateHistoryAt(const ClimateHistory *h, uint16_t idx, float *temp_c, float *rh_pct) {
  ClimateSlot s;
  if (idx < h->count) {
    s = h->slot[(h->next + CLIMATE_SLOTS - h->count + idx) % CLIMATE_SLOTS];
  } else if (idx == h->count && h->open && h->n) {
    s = climateSlotMean(h->sum_t, h->sum_rh, h->n);
  } else {
    return false;
  }
  if (s.rh_centi == CLIMATE_RH_EMPTY) return false;
  *temp_c = s.temp_centi / CLIMATE_CENTI;
  *rh_pct = s.rh_centi / CLIMATE_CENTI;
  return true;
}
