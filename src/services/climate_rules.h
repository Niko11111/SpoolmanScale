#pragma once

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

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

// ============================================================
//  DRAWING THE HISTORY: TIME OF EACH POINT, AXIS SPAN, VALUE RANGE
// ============================================================

constexpr float CLIMATE_MS_PER_MIN = 60000.0f;
constexpr float CLIMATE_SLOT_MIN = 10.0f;
// The time axis grows with the history in these steps, so a scale that
// started minutes ago does not show them as a sliver at the right edge.
constexpr uint16_t CLIMATE_AXIS_STEPS_MIN[] = { 60, 180, 360, 720, 1440 };
constexpr uint8_t CLIMATE_AXIS_STEP_COUNT = sizeof(CLIMATE_AXIS_STEPS_MIN) / sizeof(CLIMATE_AXIS_STEPS_MIN[0]);
// Air above and below the curve, as a share of the value range.
constexpr float CLIMATE_RANGE_PAD = 0.08f;

struct ClimatePoint {
  float age_min;   // minutes before now
  bool ok;         // false: a slot without a reading, the line breaks here
  float temp_c;
  float rh_pct;
};

// Every point the curve has, oldest first: the closed slots at their middle,
// then the open slot's single readings at their own time.
inline uint16_t climatePointCount(const ClimateHistory *h) {
  return (uint16_t)(h->count + h->recent_n);
}

inline ClimatePoint climatePointAt(const ClimateHistory *h, uint16_t idx, uint32_t now_ms) {
  ClimatePoint p = { 0, false, 0, 0 };
  const float edge_min = h->open ? (uint32_t)(now_ms - h->open_ms) / CLIMATE_MS_PER_MIN : 0;
  if (idx < h->count) {
    p.age_min = edge_min + (h->count - 1 - idx) * CLIMATE_SLOT_MIN + CLIMATE_SLOT_MIN / 2;
    p.ok = climateHistoryAt(h, idx, &p.temp_c, &p.rh_pct);
    return p;
  }
  uint32_t at = 0;
  p.ok = climateHistoryRecentAt(h, (uint8_t)(idx - h->count), &p.temp_c, &p.rh_pct, &at);
  if (p.ok) p.age_min = (uint32_t)(now_ms - at) / CLIMATE_MS_PER_MIN;
  return p;
}

// The smallest step that holds the oldest point.
inline uint16_t climateAxisSpanMin(float oldest_min) {
  for (uint8_t i = 0; i < CLIMATE_AXIS_STEP_COUNT; i++) {
    if (oldest_min <= CLIMATE_AXIS_STEPS_MIN[i]) return CLIMATE_AXIS_STEPS_MIN[i];
  }
  return CLIMATE_AXIS_STEPS_MIN[CLIMATE_AXIS_STEP_COUNT - 1];
}

struct ClimateRange {
  float lo;
  float hi;
};

// The value axis for readings between vmin and vmax: at least min_span wide,
// centred on them, with a little air so the line never sits on the frame.
inline ClimateRange climateChartRange(float vmin, float vmax, float min_span) {
  ClimateRange r = { vmin, vmax };
  if (r.hi - r.lo < min_span) {
    const float mid = (r.hi + r.lo) / 2;
    r.lo = mid - min_span / 2;
    r.hi = mid + min_span / 2;
  }
  const float pad = (r.hi - r.lo) * CLIMATE_RANGE_PAD;
  r.lo -= pad;
  r.hi += pad;
  return r;
}

// ============================================================
//  FAHRENHEIT FOR THE ROOM TEMPERATURE
//  Only the room: print and drying temperatures stay in Celsius, as every
//  slicer, spool box and backend gives them, in the US too.
// ============================================================

constexpr float CLIMATE_F_PER_C = 1.8f;
constexpr float CLIMATE_F_AT_ZERO_C = 32.0f;

inline float climateCtoF(float c) { return c * CLIMATE_F_PER_C + CLIMATE_F_AT_ZERO_C; }
// A span of degrees (a range, an axis) has no offset.
inline float climateSpanCtoF(float dc) { return dc * CLIMATE_F_PER_C; }

// ============================================================
//  TIME AXIS MARKS
//  Every mark falls on a round time: 1 h in quarters (15 min), 3 h and 6 h
//  in thirds (1 h, 2 h), 12 h and 24 h in quarters (3 h, 6 h).
// ============================================================

constexpr uint16_t CLIMATE_MIN_PER_HOUR = 60;

inline uint8_t climateAxisDivisions(uint16_t span_min) {
  return (span_min == 180 || span_min == 360) ? 3 : 4;
}

// Minutes before now of mark k (0 = left edge) on an axis of span_min.
inline uint16_t climateAxisMarkAgo(uint16_t span_min, uint8_t k) {
  return (uint16_t)(span_min - k * (span_min / climateAxisDivisions(span_min)));
}

// "-6 h" on the hour, "-45 min" otherwise.
inline void climateAgoLabel(char *buf, size_t len, uint16_t ago_min) {
  if (ago_min % CLIMATE_MIN_PER_HOUR == 0) snprintf(buf, len, "-%u h", (unsigned)(ago_min / CLIMATE_MIN_PER_HOUR));
  else                                     snprintf(buf, len, "-%u min", (unsigned)ago_min);
}

// Humidity has a physical range; an axis padded past it would read "104 %".
constexpr float CLIMATE_RH_AXIS_MIN = 0.0f;
constexpr float CLIMATE_RH_AXIS_MAX = 100.0f;

inline ClimateRange climateClampRange(ClimateRange r, float lo, float hi) {
  if (r.lo < lo) r.lo = lo;
  if (r.hi > hi) r.hi = hi;
  return r;
}

// ============================================================
//  CARRYING THE HISTORY ACROSS A RESTART OR A STANDBY
//  The history is kept in RTC memory, which survives everything but a power
//  cut, but its times are millis() of the boot that wrote them. After the
//  next boot every stored time is moved so that its age is what it was then
//  plus the time the scale was away; the slots that passed meanwhile are
//  filled as empty by the next reading, like any other gap.
// ============================================================

// old_now_ms: millis() when the history was last written. new_now_ms: now.
// away_ms: wall clock time between the two, from the NTP clock.
inline uint32_t climateShiftTime(uint32_t t_ms, uint32_t old_now_ms, uint32_t new_now_ms, uint32_t away_ms) {
  const uint32_t age = (uint32_t)(old_now_ms - t_ms) + away_ms;
  return (uint32_t)(new_now_ms - age);
}

inline void climateHistoryShift(ClimateHistory *h, uint32_t old_now_ms, uint32_t new_now_ms, uint32_t away_ms) {
  if (h->open) h->open_ms = climateShiftTime(h->open_ms, old_now_ms, new_now_ms, away_ms);
  for (uint8_t i = 0; i < h->recent_n; i++) {
    h->recent_ms[i] = climateShiftTime(h->recent_ms[i], old_now_ms, new_now_ms, away_ms);
  }
}
