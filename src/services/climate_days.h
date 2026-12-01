#pragma once

#include <stdint.h>

#include "services/climate_day_rules.h"

// ============================================================
//  ROOM CLIMATE PER DAY, FOR THE LONG RUN
//
//  One record per calendar day (climate_day_rules.h), the base for the
//  drying evaluation. The days are kept in a ring of 16 kB in the data
//  partition, behind the filament index (climate_ring.h): 1020 records, over
//  two years, written once a day and appended, so a sector is erased only
//  every 255 days. The day being collected lives in RTC memory and survives
//  a restart, an update and the standby; against a power cut it is also
//  saved to flash every hour (climate_checkpoint.h), so a cut loses at most
//  that hour, and a day over while the scale was off is still stored.
//  Everything runs on the loop task.
// ============================================================

// How many days the ring holds at most.
constexpr uint16_t CLIMATE_DAYS_CAPACITY = 1020;

// From the loop with every reading. Needs the clock: a day is a calendar
// day in the scale's time zone, so nothing is counted before NTP.
void climateDaysAdd(float temp_c, float rh_pct);

// Every stored day into `out`, which holds CLIMATE_DAYS_CAPACITY, oldest
// date first, each date once. Returns how many. Reads 16 kB of flash;
// *complete is false when part of it could not be read.
uint16_t climateDaysRead(ClimateDayRec *out, bool *complete);

// Today's day so far. False without one or without the clock.
bool climateDayToday(ClimateDayRec *out);

// Counts the days stored since boot, so a reader that copied the days can
// tell its copy is out of date.
uint32_t climateDaysGeneration();

// Today as a day number (climate_day_rules.h), in the scale's time zone.
// False before NTP.
bool climateDayIndexToday(uint16_t *day);
