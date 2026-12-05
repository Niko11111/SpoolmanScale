#pragma once

#include <stddef.h>
#include <stdint.h>

// ============================================================
//  ROOM CLIMATE IN THE DRYING REMINDER - the kept days, applied
//
//  The rules are in drying_climate_rules.h; this holds a copy of the kept
//  days in PSRAM so the traffic light, drawn for every AMS bay, never reads
//  the flash. The copy is renewed when a day is stored. Loop task only, like
//  the days themselves.
// ============================================================

// The `calendar_days` up to today as they count with the room climate.
// Unchanged without the clock or without memory for the copy.
int dryingClimateDays(int calendar_days);

// Over the last `span` days: the mean humidity of the measured ones and the
// mean factor they count with. False without a measured day among them.
bool dryingClimateRecent(uint16_t span, float *rh_mean, float *factor);

// "Last 30 days: 52 % on average, a day counts as 1.04", or that no day has
// been measured yet.
void dryingClimateRecentText(char *out, size_t len);
