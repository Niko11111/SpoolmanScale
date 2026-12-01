#pragma once

#include <stdint.h>

#include "services/climate_rules.h"

// What the scale keeps of the room climate: the smoothed current value and
// the last 24 hours in ten minute slots. The history sits in RTC memory
// (about 760 bytes) and survives a restart, an update, a crash and the
// standby; only a power cut ends it. Fed by the climate sensor driver from
// the loop task; read by the web page and the display from the same task.

// At boot, before the first reading: checks what RTC memory kept.
void climateStoreBegin();

void climateStoreAdd(float temp_c, float rh_pct, uint32_t now_ms);
// The sensor went away: the average starts over with the next reading, the
// history stays and shows the gap.
void climateStoreRestartSmoothing();
// False until there is a reading.
bool climateStoreSmoothed(float *temp_c, float *rh_pct);
const ClimateHistory &climateStoreHistory();
