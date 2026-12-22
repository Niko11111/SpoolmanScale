#pragma once

#include <stddef.h>
#include <stdint.h>

// ============================================================
//  THE TIME ZONE TABLE
//
//  One row per way a clock runs on Earth today: every zone of tzdata that
//  has people in it lands on one of these rows, which
//  test/test_time_zones.py proves against test/fixtures/tz/tz_reference.tsv.
//
//  The POSIX string carries the switching rules, not just the offset, which
//  is the whole reason the table exists: configTime() takes numbers, and
//  numbers cannot say when summer time starts. See syncNTP().
//
//  "id" is the tzdata name of a zone on the row. It is what the device
//  stores, so a country that changes its rules reaches every scale with the
//  next update: the string comes from the table at boot, not from the NVS.
//  Ids never change once shipped. An id the table no longer has is not lost:
//  the scale falls back to the POSIX string it stored beside it.
//
//  Names and cities are proper names and stay untranslated, ASCII apart from
//  the French accents the supplement fonts carry.
// ============================================================

// Where a row is listed in the picker. A row may sit in two regions: Honolulu
// is looked for under America as often as under the Pacific.
enum TimeZoneRegion : uint8_t {
  TZR_EUROPE   = 1 << 0,
  TZR_AFRICA   = 1 << 1,
  TZR_NAMERICA = 1 << 2,   // North and Central America and the Caribbean
  TZR_SAMERICA = 1 << 3,
  TZR_ASIA     = 1 << 4,   // the Middle East included
  TZR_PACIFIC  = 1 << 5,   // Australia and the Pacific islands
};
constexpr uint8_t TZ_REGION_COUNT = 6;

struct TimeZoneEntry {
  const char *id;       // tzdata name, the stored key
  const char *name;     // what the settings row shows
  const char *tz;       // POSIX string for newlib's tzset()
  const char *offset;   // "UTC+1 / +2": a hint for the picker, never computed with
  const char *cities;   // what the picker lists, to find a zone by its town
  uint8_t     regions;  // TimeZoneRegion bits, 0 for UTC (listed above the regions)
};

extern const TimeZoneEntry TZ_LIST[];
extern const size_t        TZ_COUNT;

// The region bit of a picker position, 0 to TZ_REGION_COUNT - 1.
uint8_t timeZoneRegionBit(uint8_t region_index);

// Index of the row with this id or this POSIX string, -1 when there is none.
int timeZoneFindId(const char *id);
int timeZoneFindPosix(const char *tz);

// The row a stored zone means: the stored id, unless the stored string names
// another row - a firmware before the id writes only the string, so after a
// downgrade it holds the newer choice. A string no row carries is the other
// case: the row's rule changed with an update, and the id finds it; without
// an id that string means no row (-1). Nothing stored: `fallback`.
int timeZoneResolve(const char *stored_id, const char *stored_tz, int fallback);
