#pragma once

#include <stdint.h>

#include "services/climate_day_rules.h"

// ============================================================
//  ROOM CLIMATE PER DAY, FOR THE LONG RUN
//
//  One record per calendar day (climate_day_rules.h), the base for the
//  drying evaluation. The days are kept in a ring of 16 kB in the data
//  partition, behind the filament index: 1024 records, a year and more,
//  written once a day and appended, so a sector is erased only every 256
//  days. The day being collected lives in RTC memory and survives a restart,
//  an update and the standby; a power cut loses only what it held so far.
//  Everything runs on the loop task.
// ============================================================

// From the loop with every reading. Needs the clock: a day is a calendar
// day in the scale's time zone, so nothing is counted before NTP.
void climateDaysAdd(float temp_c, float rh_pct);

// The stored days, oldest first, at most `max`. Returns how many.
uint16_t climateDaysRead(ClimateDayRec *out, uint16_t max);

// The day being collected so far. False without one.
bool climateDayToday(ClimateDayRec *out);
