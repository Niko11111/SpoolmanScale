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

// How many days the ring holds at most.
constexpr uint16_t CLIMATE_DAYS_CAPACITY = 1024;

// From the loop with every reading. Needs the clock: a day is a calendar
// day in the scale's time zone, so nothing is counted before NTP.
void climateDaysAdd(float temp_c, float rh_pct);

// The stored days, oldest first, at most `max`. Returns how many.
uint16_t climateDaysRead(ClimateDayRec *out, uint16_t max);

// The day being collected so far. False without one.
bool climateDayToday(ClimateDayRec *out);

// Counts the days stored since boot, so a reader that copied the days can
// tell its copy is out of date.
uint32_t climateDaysGeneration();

// Today as a day number (climate_day_rules.h), in the scale's time zone.
// False before NTP.
bool climateDayIndexToday(uint16_t *day);
